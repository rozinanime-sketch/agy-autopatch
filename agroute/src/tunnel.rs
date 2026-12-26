//! Локальный HTTP CONNECT → Cloudflare Worker WebSocket (`wss://.../apiws`) туннель.
//!
//! Без tokio и без сторонних WS-библиотек: на каждое соединение один поток с
//! неблокирующим дуплексом `TcpStream` + `rustls::ClientConnection`.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};

use crate::candidate::Candidate;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const IDLE_SLEEP: Duration = Duration::from_millis(2);
const MAX_WS_FRAME: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct WorkerTarget {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub edge_ip: Option<String>,
    pub token: String,
}

impl WorkerTarget {
    pub fn from_candidate(candidate: &Candidate, token: String) -> Option<Self> {
        let (host, port, path, edge_ip) = candidate.worker_endpoint()?;
        Some(Self {
            host,
            port,
            path,
            edge_ip,
            token,
        })
    }
}

pub struct LocalProxy {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl LocalProxy {
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for LocalProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn tls_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid default TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// Запускает локальный HTTP CONNECT-прокси на `127.0.0.1:0`.
pub fn start_local_proxy(target: WorkerTarget) -> io::Result<LocalProxy> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let tls = tls_config();

    thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((client, _)) => {
                    let target = target.clone();
                    let tls = Arc::clone(&tls);
                    let stop = Arc::clone(&stop_flag);
                    thread::spawn(move || {
                        let _ = handle_client(client, &target, tls, stop);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    Ok(LocalProxy { addr, stop })
}

fn read_http_head(stream: &mut TcpStream) -> io::Result<String> {
    stream.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "header too large"));
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_connect_target(head: &str) -> Option<(String, u16)> {
    let first = head.lines().next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if !method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let (host, port_str) = target.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let host = host.trim_matches(['[', ']']).to_string();
    if host.is_empty() {
        return None;
    }
    Some((host, port))
}

fn is_verbose() -> bool {
    std::env::var("AGROUTE_VERBOSE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn connect_upstream_addr(target: &WorkerTarget) -> io::Result<SocketAddr> {
    if let Some(ref ip_str) = target.edge_ip {
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid edge_ip"))?;
        return Ok(SocketAddr::new(ip, target.port));
    }
    let mut addrs = (target.host.as_str(), target.port).to_socket_addrs()?;
    addrs
        .find(|a| a.is_ipv4())
        .or_else(|| (target.host.as_str(), target.port).to_socket_addrs().ok()?.next())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "worker address not found"))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    seed ^= &out as *const _ as u64;
    for b in &mut out {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *b = (seed >> 33) as u8;
    }
    out
}

fn encode_ws_binary_frame(payload: &[u8]) -> Vec<u8> {
    let mask = random_bytes::<4>();
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x82); // FIN + binary opcode
    let len = payload.len();
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask[i & 3]);
    }
    frame
}

fn encode_ws_control_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = random_bytes::<4>();
    let len = payload.len().min(125);
    let mut frame = Vec::with_capacity(len + 6);
    frame.push(0x80 | (opcode & 0x0f));
    frame.push(0x80 | (len as u8));
    frame.extend_from_slice(&mask);
    for (i, byte) in payload[..len].iter().enumerate() {
        frame.push(byte ^ mask[i & 3]);
    }
    frame
}

enum DecodedFrame {
    NeedMore,
    Data(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close(Option<u16>, String),
    Invalid,
}

fn try_decode_ws_frame(buf: &mut Vec<u8>) -> DecodedFrame {
    if buf.len() < 2 {
        return DecodedFrame::NeedMore;
    }
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    let mut len = (buf[1] & 0x7f) as usize;
    let mut pos = 2;

    if len == 126 {
        if buf.len() < pos + 2 {
            return DecodedFrame::NeedMore;
        }
        len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
    } else if len == 127 {
        if buf.len() < pos + 8 {
            return DecodedFrame::NeedMore;
        }
        let wide = u64::from_be_bytes([
            buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3],
            buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7],
        ]);
        if wide > MAX_WS_FRAME as u64 {
            return DecodedFrame::Invalid;
        }
        len = wide as usize;
        pos += 8;
    }

    if len > MAX_WS_FRAME {
        return DecodedFrame::Invalid;
    }

    let mask_key = if masked {
        if buf.len() < pos + 4 {
            return DecodedFrame::NeedMore;
        }
        let m = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        Some(m)
    } else {
        None
    };

    if buf.len() < pos + len {
        return DecodedFrame::NeedMore;
    }

    let mut payload = buf[pos..pos + len].to_vec();
    if let Some(m) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    buf.drain(..pos + len);

    match opcode {
        0x00..=0x02 => DecodedFrame::Data(payload),
        0x08 => {
            let (code, reason) = if payload.len() >= 2 {
                let c = u16::from_be_bytes([payload[0], payload[1]]);
                let r = String::from_utf8_lossy(&payload[2..]).into_owned();
                (Some(c), r)
            } else {
                (None, String::new())
            };
            DecodedFrame::Close(code, reason)
        }
        0x09 => DecodedFrame::Ping(payload),
        0x0a => DecodedFrame::Pong,
        _ => DecodedFrame::Invalid,
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn handle_client(
    mut client: TcpStream,
    target: &WorkerTarget,
    tls_cfg: Arc<ClientConfig>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let head = read_http_head(&mut client)?;
    let Some((dst_host, dst_port)) = parse_connect_target(&head) else {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        return Ok(());
    };
    if dst_port != 443 {
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        return Ok(());
    }

    let addr = connect_upstream_addr(target)?;
    let verbose = is_verbose();
    let fake_enabled = std::env::var("AGROUTE_FAKE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let fake_sni = std::env::var("AGROUTE_FAKE_SNI")
        .unwrap_or_else(|_| "www.google.com".to_string());
    let fake_ttl = std::env::var("AGROUTE_FAKE_TTL")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(12);

    // До 3 попыток открытия TCP+TLS+WS 101: при fake+TTL разовая потеря пакета
    // даёт 502 Bad Gateway, а тихий повтор сразу вытягивает соединение.
    let mut established = None;
    for attempt in 1..=3 {
        let mut tcp = match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => s,
            Err(e) => {
                if verbose {
                    eprintln!("agroute tunnel: [{attempt}/3] TCP до {addr} не открылся: {e}");
                }
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(CONNECT_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(CONNECT_TIMEOUT));

        let server_name = ServerName::try_from(target.host.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid worker host"))?;
        let mut conn = ClientConnection::new(Arc::clone(&tls_cfg), server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        let ws_key = base64::engine::general_purpose::STANDARD.encode(random_bytes::<16>());
        let req = format!(
            "GET {}?host={}&port=443 HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: binary\r\n\
             X-Relay-Token: {}\r\n\
             \r\n",
            target.path, dst_host, target.host, ws_key, target.token
        );

        // Попытки 1-2 — с fake-приманкой (если включена), попытка 3 — обычный TLS
        // (выручает, если пользователь уже через VPN или чистую сеть, где fake мешает).
        if fake_enabled && attempt < 3 {
            let mut real_hello = Vec::new();
            while conn.wants_write() {
                let _ = conn.write_tls(&mut real_hello);
            }
            if !real_hello.is_empty() {
                match crate::fake::send_fake_hello(&tcp, &real_hello, &fake_sni, fake_ttl, true) {
                    Ok(true) => {
                        if verbose {
                            eprintln!("agroute fake: [{attempt}/3] приманка SNI={fake_sni} TTL={fake_ttl} ({} B)", real_hello.len());
                        }
                    }
                    Ok(false) => {
                        let _ = tcp.write_all(&real_hello);
                    }
                    Err(e) => {
                        if verbose {
                            eprintln!("agroute fake: [{attempt}/3] ошибка: {e}");
                        }
                        continue;
                    }
                }
            }
        }

        let mut tls_stream = rustls::Stream::new(&mut conn, &mut tcp);
        if let Err(e) = tls_stream.write_all(req.as_bytes()).and_then(|_| tls_stream.flush()) {
            if verbose {
                eprintln!("agroute tunnel: [{attempt}/3] TLS/запрос к воркеру ({dst_host}): {e}");
            }
            continue;
        }

        let mut ws_in = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        loop {
            match tls_stream.read(&mut tmp) {
                Ok(0) => {
                    if verbose {
                        eprintln!("agroute tunnel: [{attempt}/3] закрыто до 101 ({dst_host})");
                    }
                    break;
                }
                Ok(n) => {
                    ws_in.extend_from_slice(&tmp[..n]);
                    if let Some(end) = find_header_end(&ws_in) {
                        header_end = Some(end);
                        break;
                    }
                    if ws_in.len() > 16 * 1024 {
                        break;
                    }
                }
                Err(e) => {
                    if verbose {
                        eprintln!("agroute tunnel: [{attempt}/3] ошибка чтения ({dst_host}): {e}");
                    }
                    break;
                }
            }
        }
        drop(tls_stream);

        let Some(end) = header_end else {
            continue;
        };
        let status_line = String::from_utf8_lossy(&ws_in[..end]);
        if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
            let first = status_line.lines().next().unwrap_or("unknown");
            if verbose {
                eprintln!("agroute tunnel: [{attempt}/3] воркер отклонил /apiws ({dst_host}): {first}");
            }
            // На 403/404 повторять бессмысленно.
            if first.contains(" 403") || first.contains(" 404") {
                break;
            }
            continue;
        }
        ws_in.drain(..end);
        established = Some((tcp, conn, ws_in));
        break;
    }

    let Some((mut tcp, mut conn, mut ws_in)) = established else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return Ok(());
    };

    if verbose {
        eprintln!("agroute tunnel: WS 101 открыт до {dst_host} через {addr}");
    }
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;

    tcp.set_nonblocking(true)?;
    client.set_nonblocking(true)?;

    let mut client_buf = [0u8; 16 * 1024];
    let mut tls_buf = [0u8; 16 * 1024];
    let mut client_out: Vec<u8> = Vec::new();
    let mut client_closed = false;
    let mut up_bytes: u64 = 0;
    let mut down_bytes: u64 = 0;

    while !stop.load(Ordering::Relaxed) {
        let mut progressed = false;

        // 1. Клиент -> WS -> TLS
        if !client_closed {
            match client.read(&mut client_buf) {
                Ok(0) => {
                    client_closed = true;
                    let close = encode_ws_control_frame(0x08, &[]);
                    let _ = conn.writer().write_all(&close);
                    progressed = true;
                }
                Ok(n) => {
                    up_bytes += n as u64;
                    let frame = encode_ws_binary_frame(&client_buf[..n]);
                    let _ = conn.writer().write_all(&frame);
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }

        // 2. TLS -> сокет воркера (запись)
        while conn.wants_write() {
            match conn.write_tls(&mut tcp) {
                Ok(0) => break,
                Ok(_) => progressed = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return Ok(()),
            }
        }

        // 3. Сокет воркера -> TLS (чтение)
        if conn.wants_read() {
            match conn.read_tls(&mut tcp) {
                Ok(0) => {
                    if client_out.is_empty() {
                        break;
                    }
                }
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        break;
                    }
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }

        // 4. Расшифрованный WS-поток -> кадры -> очередь на клиента
        loop {
            match conn.reader().read(&mut tls_buf) {
                Ok(0) => break,
                Ok(n) => {
                    ws_in.extend_from_slice(&tls_buf[..n]);
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return Ok(()),
            }
        }

        loop {
            match try_decode_ws_frame(&mut ws_in) {
                DecodedFrame::NeedMore => break,
                DecodedFrame::Data(data) => {
                    down_bytes += data.len() as u64;
                    client_out.extend_from_slice(&data);
                    progressed = true;
                }
                DecodedFrame::Ping(p) => {
                    let pong = encode_ws_control_frame(0x0a, &p);
                    let _ = conn.writer().write_all(&pong);
                    progressed = true;
                }
                DecodedFrame::Pong => {}
                DecodedFrame::Close(code, reason) => {
                    if verbose {
                        if let Some(c) = code {
                            if c != 1000 {
                                eprintln!("agroute tunnel: WS close {c} ({dst_host}): {reason}");
                            }
                        }
                    }
                    if !client_out.is_empty() {
                        let _ = client.set_nonblocking(false);
                        let _ = client.write_all(&client_out);
                    }
                    return Ok(());
                }
                DecodedFrame::Invalid => {
                    if verbose {
                        eprintln!("agroute tunnel: некорректный WS-фрейм ({dst_host})");
                    }
                    return Ok(());
                }
            }
        }

        // 5. Очередь -> клиент
        if !client_out.is_empty() {
            match client.write(&client_out) {
                Ok(0) => break,
                Ok(n) => {
                    client_out.drain(..n);
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }

        if !progressed {
            thread::sleep(IDLE_SLEEP);
        }
    }

    if verbose {
        eprintln!("agroute tunnel: закрыт ({dst_host}), ↑{up_bytes} B / ↓{down_bytes} B");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_frame_roundtrip_unmasked() {
        let mut buf = Vec::new();
        buf.push(0x82);
        buf.push(5);
        buf.extend_from_slice(b"hello");
        match try_decode_ws_frame(&mut buf) {
            DecodedFrame::Data(d) => assert_eq!(d, b"hello"),
            _ => panic!("expected binary data frame"),
        }
        assert!(buf.is_empty());
    }

    #[test]
    fn parse_connect_request() {
        let req = "CONNECT ipinfo.io:443 HTTP/1.1\r\nHost: ipinfo.io:443\r\n\r\n";
        assert_eq!(parse_connect_target(req), Some(("ipinfo.io".to_string(), 443)));
    }
}
