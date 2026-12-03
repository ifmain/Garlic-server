use super::{connect, Access};
use garlic_relay_session::SessionError;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{convert::Infallible, env, fs, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::TlsAcceptor;

pub async fn serve() -> Result<(), SessionError> {
    let origin = reqwest::Url::parse(&env::var("GARLIC_PUBLIC_URL")?)?;
    if origin.scheme() != "https"
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || !origin.username().is_empty()
        || origin.password().is_some()
    {
        return Err("invalid Garlic authorization origin".into());
    }
    let mut client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .tls_built_in_root_certs(false)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8));
    for cert in reqwest::Certificate::from_pem_bundle(&fs::read(env::var("GARLIC_CA_CERT")?)?)? {
        client = client.add_root_certificate(cert);
    }
    let access = Access::Network(client.build()?, origin.join("/v1/auth/device/check")?);
    let certificates = CertificateDer::pem_file_iter(env::var("GARLIC_TLS_CERT")?)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(env::var("GARLIC_TLS_KEY")?)?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certificates, key)?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(env::var("GARLIC_TRUSTTUNNEL_BIND")?).await?;
    let sockets = Arc::new(Semaphore::new(1024));
    let streams = Arc::new(Semaphore::new(1024));
    loop {
        let permit = sockets.clone().acquire_owned().await?;
        let (socket, _) = listener.accept().await?;
        let (access, tls, streams) = (access.clone(), tls.clone(), streams.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(socket)) =
                tokio::time::timeout(Duration::from_secs(10), tls.accept(socket)).await
            else {
                return;
            };
            if socket.get_ref().1.alpn_protocol() != Some(b"h2") {
                return;
            }
            let service = hyper::service::service_fn(move |request| {
                let (access, streams) = (access.clone(), streams.clone());
                async move { Ok::<_, Infallible>(connect(request, access, streams, false).await) }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .max_concurrent_streams(128)
                .serve_connection(TokioIo::new(socket), service)
                .await;
        });
    }
}
