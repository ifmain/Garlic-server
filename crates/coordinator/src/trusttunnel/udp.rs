use garlic_relay_session::destination::target_allowed;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

fn address(bytes: &[u8]) -> SocketAddr {
    let field: [u8; 16] = bytes[..16].try_into().unwrap();
    let ip = if field[..12] == [0; 12] {
        IpAddr::V4(Ipv4Addr::new(field[12], field[13], field[14], field[15]))
    } else {
        field.into()
    };
    SocketAddr::new(ip, u16::from_be_bytes([bytes[16], bytes[17]]))
}

async fn udp_flow(
    source: SocketAddr,
    destination: SocketAddr,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let bind = if destination.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(destination).await?;
    let mut buffer = vec![0; 65535];
    loop {
        tokio::select! {
            packet=outgoing.recv()=>match packet { Some(data)=>{socket.send(&data).await?;}, None=>break },
            size=socket.recv(&mut buffer)=>{
                let size=size?;
                let mut frame=Vec::with_capacity(40+size);
                frame.extend_from_slice(&((36+size) as u32).to_be_bytes());
                for addr in [destination,source] {
                    match addr.ip() {
                        IpAddr::V4(ip)=>{frame.extend_from_slice(&[0;12]);frame.extend_from_slice(&ip.octets());},
                        IpAddr::V6(ip)=>frame.extend_from_slice(&ip.octets())
                    }
                    frame.extend_from_slice(&addr.port().to_be_bytes());
                }
                frame.extend_from_slice(&buffer[..size]);
                if replies.send(frame).await.is_err(){break}
            }
            _=tokio::time::sleep(Duration::from_secs(60))=>break,
        }
    }
    Ok(())
}

pub(super) async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    fixture: bool,
) -> io::Result<()> {
    let (mut input, mut output) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let read = async {
        let mut flows = HashMap::<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>>::new();
        let mut workers = JoinSet::new();
        loop {
            let size = input.read_u32().await? as usize;
            if !(37..=65508).contains(&size) {
                return Err(io::Error::other("invalid UDP frame size"));
            }
            let mut data = vec![0; size];
            timeout(Duration::from_secs(10), input.read_exact(&mut data)).await??;
            let source = address(&data[..18]);
            let dest = address(&data[18..36]);
            let offset = 37 + usize::from(data[36]);
            if offset > size {
                return Err(io::Error::other("invalid application name"));
            }
            if dest.port() == 0 || !target_allowed(dest.ip(), fixture) {
                continue;
            }
            while workers.try_join_next().is_some() {}
            flows.retain(|_, q| !q.is_closed());
            if !flows.contains_key(&(source, dest)) {
                if flows.len() >= 64 {
                    continue;
                }
                let (send, recv) = mpsc::channel(8);
                workers.spawn(udp_flow(source, dest, recv, tx.clone()));
                flows.insert((source, dest), send);
            }
            let _ = flows[&(source, dest)].try_send(data.split_off(offset));
        }
    };
    let write = async {
        while let Some(frame) = rx.recv().await {
            output.write_all(&frame).await?;
        }
        Ok(())
    };
    tokio::select! { result=read=>result,result=write=>result }
}
