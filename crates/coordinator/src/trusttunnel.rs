mod udp;
use crate::http::{blocking, check_lease, Shared};
use axum::{
    body::Body,
    http::{header, Method, Request, Response, StatusCode, Version},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use garlic_relay_session::destination;
use hyper_util::rt::TokioIo;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};

fn reply(code: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = code;
    response
}

pub mod listener;
#[derive(Clone)]
pub(crate) enum Access {
    Local(Shared),
    Network(reqwest::Client, reqwest::Url),
}

async fn authorized(access: Access, lease: &str, session: &str) -> bool {
    let app = match access {
        Access::Local(app) => app,
        Access::Network(client, url) => {
            let result = client
                .post(url)
                .bearer_auth(session)
                .json(&serde_json::json!({"token":lease}))
                .send()
                .await;
            return match result {
                Ok(r) if r.status() == reqwest::StatusCode::OK => r
                    .json::<serde_json::Value>()
                    .await
                    .ok()
                    .is_some_and(|v| v["ok"] == true),
                _ => false,
            };
        }
    };
    let accounts = app.clone();
    let token = session.to_owned();
    let Ok((user, _)) = blocking(move || accounts.accounts.user(&token)).await else {
        return false;
    };
    check_lease(app, session, &user, lease).await.is_ok()
}

pub(crate) async fn connect(
    mut request: Request<hyper::body::Incoming>,
    app: Access,
    slots: Arc<Semaphore>,
    fixture: bool,
) -> Response<Body> {
    if request.method() != Method::CONNECT || request.version() != Version::HTTP_2 {
        return reply(StatusCode::METHOD_NOT_ALLOWED);
    }
    let Some(target) = request.uri().authority().map(|a| a.as_str().to_owned()) else {
        return reply(StatusCode::BAD_REQUEST);
    };
    let Some(credentials) = request
        .headers()
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .filter(|s| s.len() <= 8192)
        .and_then(|v| STANDARD.decode(v).ok())
        .and_then(|v| String::from_utf8(v).ok())
    else {
        return reply(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    };
    let Some((lease, token)) = credentials.split_once(':') else {
        return reply(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    };
    if !authorized(app.clone(), lease, token).await {
        return reply(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    }
    if target == "_check" {
        return reply(StatusCode::OK);
    }
    let Ok(permit) = slots.try_acquire_owned() else {
        return reply(StatusCode::SERVICE_UNAVAILABLE);
    };
    let socket = if target == "_udp2" {
        None
    } else {
        if target.starts_with('_') {
            return reply(StatusCode::NOT_IMPLEMENTED);
        }
        let Ok(Ok(Some(peer))) = timeout(
            Duration::from_secs(8),
            tokio::task::spawn_blocking(move || destination::select(&target, fixture)),
        )
        .await
        else {
            return reply(StatusCode::FORBIDDEN);
        };
        let Ok(Ok(socket)) = timeout(Duration::from_secs(8), TcpStream::connect(peer)).await else {
            return reply(StatusCode::BAD_GATEWAY);
        };
        Some(socket)
    };
    let upgrade = hyper::upgrade::on(&mut request);
    let (lease, token) = (lease.to_owned(), token.to_owned());
    tokio::spawn(async move {
        let _permit = permit;
        let Ok(Ok(stream)) = timeout(Duration::from_secs(8), upgrade).await else {
            return;
        };
        let mut tunnel = TokioIo::new(stream);
        tokio::select! {
            _ = async {match socket {
                Some(mut peer) => {let _ = tokio::io::copy_bidirectional(&mut tunnel,&mut peer).await;}
                None => {let _ = udp::serve(tunnel, fixture).await;}
            }} => {},
            _ = async {loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                if !authorized(app.clone(), &lease, &token).await {break}
            }} => {}
        }
    });
    reply(StatusCode::OK)
}
