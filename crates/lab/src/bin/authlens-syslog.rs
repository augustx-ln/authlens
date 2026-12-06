use authlens_endpoint::{EndpointAuth, parse_syslog_ssh_auth, valid_identifier, valid_token};
use http_body_util::Full;
use hyper::{Request, StatusCode, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use std::{
    collections::{HashMap, HashSet},
    env, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::{sleep, timeout},
};

const MAX_DATAGRAM: usize = 2_048;
const QUEUE_EVENTS: usize = 512;

struct Source {
    id: String,
    session: String,
    sequence: u64,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn read_sources(value: &str) -> io::Result<HashMap<IpAddr, Source>> {
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let mut sources = HashMap::new();
    let mut ids = HashSet::new();
    for (index, entry) in value.split(',').enumerate() {
        let (address, id) = entry
            .split_once('=')
            .ok_or_else(|| invalid("Use IP=endpoint-id for each source"))?;
        let ip: IpAddr = address
            .trim()
            .parse()
            .map_err(|_| invalid("Each syslog source needs an IP address"))?;
        let id = id.trim();
        if index >= 64
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
            || !valid_identifier(id, 64)
            || sources.contains_key(&ip)
            || !ids.insert(id)
        {
            return Err(invalid(
                "Configure up to 64 unique unicast IPs and endpoint IDs",
            ));
        }
        sources.insert(
            ip,
            Source {
                id: id.to_owned(),
                session: format!(
                    "{:016x}{:08x}",
                    started.as_nanos() as u64,
                    std::process::id().wrapping_add(index as u32)
                ),
                sequence: 0,
            },
        );
    }
    Ok(sources)
}

async fn send_event(
    address: SocketAddr,
    token: &str,
    event: &EndpointAuth,
) -> io::Result<StatusCode> {
    let stream = TcpStream::connect(address).await?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let request = Request::post("/api/endpoint-auth")
        .header("host", address.to_string())
        .header("content-type", "application/json")
        .header("x-endpoint-token", token)
        .body(Full::new(Bytes::from(serde_json::to_vec(event)?)))
        .map_err(io::Error::other)?;
    tokio::select! {
        biased;
        response = sender.send_request(request) => response.map(|value| value.status()).map_err(io::Error::other),
        result = connection => {
            result.map_err(io::Error::other)?;
            Err(io::Error::other("Monitor closed the connection"))
        }
    }
}

async fn forward(mut queue: mpsc::Receiver<EndpointAuth>, address: SocketAddr, token: String) {
    while let Some(event) = queue.recv().await {
        let mut delay = Duration::from_millis(250);
        let mut attempts = 0u64;
        loop {
            match timeout(Duration::from_secs(5), send_event(address, &token, &event)).await {
                Ok(Ok(status)) if status == StatusCode::NO_CONTENT => break,
                Ok(Ok(status))
                    if status.is_client_error() && status != StatusCode::TOO_MANY_REQUESTS =>
                {
                    eprintln!("Monitor rejected an endpoint event (HTTP {status})");
                    break;
                }
                _ => {
                    attempts += 1;
                    if attempts.is_power_of_two() {
                        eprintln!("Endpoint delivery pending after {attempts} attempts");
                    }
                    sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(10));
                }
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let bind: SocketAddr = env::var("AUTHLENS_SYSLOG_BIND")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|address: &SocketAddr| {
            !address.ip().is_unspecified() && !address.ip().is_multicast() && address.port() != 0
        })
        .ok_or_else(|| invalid("Set AUTHLENS_SYSLOG_BIND to a specific local IP and UDP port"))?;
    let mut sources = read_sources(
        &env::var("AUTHLENS_SYSLOG_SOURCES")
            .map_err(|_| invalid("Set AUTHLENS_SYSLOG_SOURCES to IP=endpoint-id pairs"))?,
    )?;
    let token = env::var("AUTHLENS_ENDPOINT_TOKEN")
        .ok()
        .filter(|token| valid_token(token))
        .ok_or_else(|| invalid("Set AUTHLENS_ENDPOINT_TOKEN to a 64-character hex secret"))?;
    let monitor_port = match env::var("AUTHLENS_SYSLOG_MONITOR_PORT") {
        Ok(value) => value
            .parse()
            .ok()
            .filter(|value| *value != 0)
            .ok_or_else(|| invalid("AUTHLENS_SYSLOG_MONITOR_PORT must be a nonzero port"))?,
        Err(env::VarError::NotPresent) => 3000,
        Err(error) => return Err(io::Error::other(error)),
    };
    let socket = UdpSocket::bind(bind).await?;
    let (sender, queue) = mpsc::channel(QUEUE_EVENTS);
    tokio::spawn(forward(
        queue,
        (Ipv4Addr::LOCALHOST, monitor_port).into(),
        token,
    ));
    eprintln!(
        "Legacy syslog receiver listening on {bind} for {} configured endpoint(s)",
        sources.len()
    );

    let mut buffer = [0; 65_536];
    let mut dropped = 0u64;
    loop {
        let (size, peer) = socket.recv_from(&mut buffer).await?;
        let Some(source) = sources.get_mut(&peer.ip()) else {
            continue;
        };
        if size > MAX_DATAGRAM {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&buffer[..size]) else {
            continue;
        };
        let Some(auth) = parse_syslog_ssh_auth(line.trim_end_matches(['\0', '\r', '\n'])) else {
            continue;
        };
        source.sequence += 1;
        let event = EndpointAuth {
            endpoint_id: source.id.clone(),
            endpoint_address: peer.ip(),
            client_address: auth.client.parse().expect("validated client address"),
            account: auth.account.to_owned(),
            outcome: auth.outcome,
            received_at_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_millis() as u64,
            sensor_session_id: source.session.clone(),
            sensor_sequence: source.sequence,
        };
        if sender.try_send(event).is_err() {
            dropped += 1;
            if dropped.is_power_of_two() {
                eprintln!("Endpoint queue full. Dropped {dropped} event(s)");
            }
        }
    }
}
