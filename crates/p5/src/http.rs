//! Loopback inbound HTTP. Never binds a public address.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use p5_core::{DeliveryMode, PeerType, PostalAddr, Roster, Trust};
use serde::Deserialize;
use serde_json::{json, Value};
use tiny_http::{Header, Method, Response, Server, StatusCode};

use crate::session_map::SessionMap;
use crate::sm::{
    declared_typ, receive_msg, Inbound, ReceiveError, SmContext, SmError, REASON_HOST_DOWN,
    REASON_NO_AGENT, REASON_NOT_CONNECTED, REASON_RATE_LIMITED,
};
use crate::turn::{TurnConfig, TurnLimiter};

pub const PRODUCT: &str = "Postal";
pub const SITE: &str = "postal.bot";
pub const COMMAND: &str = "p5";
pub const DEFAULT_HTTP_BIND: &str = "127.0.0.1:8443";
pub const DEV_SECRET_HEADER: &str = "x-p5-dev-secret";
pub const IDEMPOTENCY_HEADER: &str = "idempotency-key";

/// JSON envelope on top of [`p5_core::MAX_BODY_BYTES`].
const MAX_POST_BYTES: usize = p5_core::MAX_BODY_BYTES as usize + 64 * 1024;

/// Inbound TLS read / handshake timeout. The listen port is reachable
/// through the tunnel, so a stalled client must not hold the accept loop.
const TLS_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum BindError {
    Invalid(String),
    NotLoopback(SocketAddr),
}

impl std::fmt::Display for BindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(raw) => write!(f, "invalid P5_HTTP_BIND {raw:?}"),
            Self::NotLoopback(addr) => write!(
                f,
                "refusing non-loopback bind {addr}; Postal inbound is loopback only"
            ),
        }
    }
}

impl std::error::Error for BindError {}

/// Parse `P5_HTTP_BIND`. Default `127.0.0.1:8443`. Unspecified / public IPs fail.
pub fn parse_http_bind(raw: Option<&str>) -> Result<SocketAddr, BindError> {
    let raw = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_HTTP_BIND);
    let addr: SocketAddr = raw
        .parse()
        .map_err(|_| BindError::Invalid(raw.to_string()))?;
    if !addr.ip().is_loopback() {
        return Err(BindError::NotLoopback(addr));
    }
    Ok(addr)
}

pub fn bind_from_env() -> Result<SocketAddr, BindError> {
    parse_http_bind(std::env::var("P5_HTTP_BIND").ok().as_deref())
}

#[derive(Debug)]
pub struct HttpOut {
    pub status: u16,
    pub body: String,
}

impl HttpOut {
    fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            body: value.to_string(),
        }
    }
}

pub struct AgentState {
    pub root: PathBuf,
    pub sessions: Arc<Mutex<SessionMap>>,
    pub http_bind: SocketAddr,
    pub dev_secret: Option<String>,
    pub stop: Arc<AtomicBool>,
    /// Live frpc child. `p5 status` reads this; start failures stay `false`.
    pub tunnel_up: Arc<AtomicBool>,
    /// Override for tests; `context` also loads `P5_TYP` / config.toml.
    pub our_typ: Option<PeerType>,
    pub turn: TurnConfig,
    pub turn_limiter: Arc<Mutex<TurnLimiter>>,
}

impl AgentState {
    pub fn new(
        root: impl Into<PathBuf>,
        http_bind: SocketAddr,
        dev_secret: Option<String>,
    ) -> Self {
        Self {
            root: root.into(),
            sessions: Arc::new(Mutex::new(SessionMap::new())),
            http_bind,
            dev_secret,
            stop: Arc::new(AtomicBool::new(false)),
            tunnel_up: Arc::new(AtomicBool::new(false)),
            our_typ: None,
            turn: TurnConfig::from_env(),
            turn_limiter: Arc::new(Mutex::new(TurnLimiter::new())),
        }
    }

    pub fn context(&self) -> Result<SmContext, SmError> {
        let mut ctx = SmContext::load(&self.root)?;
        ctx.sessions = Arc::clone(&self.sessions);
        ctx.turn = self.turn.clone();
        ctx.turn_limiter = Arc::clone(&self.turn_limiter);
        if self.our_typ.is_some() {
            ctx.our_typ = self.our_typ;
        }
        Ok(ctx)
    }

    pub fn our_typ(&self) -> Option<String> {
        let ctx = self.context().ok()?;
        ctx.our_declared_typ().map(|t| t.as_str().to_string())
    }
}

pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn secrets_match(expected: &str, got: &str) -> bool {
    if expected.len() != got.len() {
        return false;
    }
    expected
        .bytes()
        .zip(got.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MsgAuth {
    Secret,
    Proof,
}

fn secret_ok(state: &AgentState, headers: &[(String, String)]) -> bool {
    let Some(expected) = state.dev_secret.as_deref().filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(got) = header_value(headers, DEV_SECRET_HEADER) else {
        return false;
    };
    secrets_match(expected, got)
}

fn proof_hex(headers: &[(String, String)]) -> Option<&str> {
    if let Some(v) = header_value(headers, p5_live::PROOF_HEADER).filter(|s| !s.is_empty()) {
        return Some(v);
    }
    let auth = header_value(headers, "authorization")?;
    let auth = auth.trim();
    if let Some(rest) = auth.strip_prefix("P5-Msg ") {
        return Some(rest.trim()).filter(|s| !s.is_empty());
    }
    let (scheme, rest) = auth.split_once(' ')?;
    if scheme.eq_ignore_ascii_case(p5_live::AUTH_SCHEME) {
        return Some(rest.trim()).filter(|s| !s.is_empty());
    }
    None
}

fn authorize_msg(state: &AgentState, headers: &[(String, String)]) -> Result<MsgAuth, HttpOut> {
    if secret_ok(state, headers) {
        return Ok(MsgAuth::Secret);
    }
    if proof_hex(headers).is_some() {
        return Ok(MsgAuth::Proof);
    }
    Err(HttpOut::json(401, json!({"error":"unauthorized"})))
}

fn not_connected(status: u16) -> HttpOut {
    HttpOut::json(
        status,
        json!({"error": REASON_NOT_CONNECTED, "reason": REASON_NOT_CONNECTED}),
    )
}

fn verify_pairing_proof(
    ctx: &SmContext,
    headers: &[(String, String)],
    body: &[u8],
    from: &PostalAddr,
) -> Result<(), HttpOut> {
    let Some(proof) = proof_hex(headers) else {
        return Err(not_connected(401));
    };
    let Some(ts) = header_value(headers, p5_live::TIMESTAMP_HEADER).filter(|s| !s.is_empty())
    else {
        return Err(not_connected(401));
    };
    let Some(nonce) = header_value(headers, p5_live::NONCE_HEADER).filter(|s| !s.is_empty()) else {
        return Err(not_connected(401));
    };
    let Some(entry) = ctx.roster.get(from) else {
        return Err(not_connected(401));
    };
    if entry.trust != Trust::Trusted {
        return Err(not_connected(403));
    }
    p5_live::verify_post_msg(&entry.public_key_pem, body, proof, ts, nonce)
        .map_err(|_| not_connected(401))
}

#[derive(Debug, Deserialize)]
struct MsgBody {
    to: String,
    from: String,
    id: String,
    #[serde(default = "default_wake")]
    wake: bool,
    #[serde(default = "default_mode")]
    mode: String,
    body: String,
}

fn default_wake() -> bool {
    true
}

fn default_mode() -> String {
    "live".into()
}

fn handle_msg(state: &AgentState, headers: &[(String, String)], body: &[u8]) -> HttpOut {
    let auth = match authorize_msg(state, headers) {
        Ok(auth) => auth,
        Err(out) => return out,
    };
    let parsed: MsgBody = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return HttpOut::json(400, json!({"error":"bad_request"})),
    };
    if let Some(key) = header_value(headers, IDEMPOTENCY_HEADER) {
        if key != parsed.id {
            return HttpOut::json(400, json!({"error":"idempotency_mismatch"}));
        }
    }

    let mut ctx = match state.context() {
        Ok(ctx) => ctx,
        Err(err) => {
            return HttpOut::json(500, json!({"error": err.to_string()}));
        }
    };
    // Only the request that carried the secret skips pairing. A configured
    // secret must not open the door for proof-signed or held mail.
    ctx.dev_secret = auth == MsgAuth::Secret;

    let default_host = ctx
        .homes
        .iter()
        .next()
        .map(|(_, row)| row.enrolled_host.clone());
    let to = match PostalAddr::parse(&parsed.to, default_host.as_deref()) {
        Ok(addr) => addr,
        Err(err) => {
            return HttpOut::json(400, json!({"error":"bad_address","hint": err.to_string()}));
        }
    };
    let from = match PostalAddr::parse(&parsed.from, default_host.as_deref()) {
        Ok(addr) => addr,
        Err(err) => {
            return HttpOut::json(400, json!({"error":"bad_address","hint": err.to_string()}));
        }
    };
    if auth == MsgAuth::Proof {
        if let Err(out) = verify_pairing_proof(&ctx, headers, body, &from) {
            // Website Accept only writes the plane. CLI accept also
            // `p5 pair list`s onto roster.json. Pull once and retry.
            if crate::pair::pull_roster(&state.root) {
                if let Ok(roster) = Roster::load(&state.root) {
                    ctx.roster = roster;
                    if verify_pairing_proof(&ctx, headers, body, &from).is_ok() {
                        // fall through with refreshed roster
                    } else {
                        return out;
                    }
                } else {
                    return out;
                }
            } else {
                return out;
            }
        }
    }
    // S7: only after the proof check, so a stranger can't learn that a
    // handle exists and is stood down (they get the same refusal as for any
    // handle). A friend is told to hold; the adopter pulls it from hold.
    if ctx.adopted.is_stood_down(&to) {
        return HttpOut::json(
            503,
            json!({
                "already": false,
                "status": "failed",
                "reason": REASON_HOST_DOWN,
                "hint": "this handle is adopted by another host; hold it",
            }),
        );
    }
    let mode = match parsed.mode.parse::<DeliveryMode>() {
        Ok(m) => m,
        Err(_) => {
            return HttpOut::json(400, json!({"error":"bad_mode"}));
        }
    };
    let typ = declared_typ(&ctx, &to).unwrap_or(PeerType::Session);
    let inbound = Inbound {
        id: parsed.id,
        to,
        from,
        body: parsed.body,
        mode,
        typ,
        files: Vec::new(),
        no_wake: !parsed.wake,
    };

    match receive_msg(&ctx, &inbound) {
        Ok(rx) => {
            let typ = declared_typ(&ctx, &inbound.to).map(|t| t.as_str().to_string());
            HttpOut::json(
                200,
                json!({
                    "already": rx.already,
                    "typ": typ,
                    "status": "delivered",
                }),
            )
        }
        Err(ReceiveError::Permanent { reason, hint }) if reason == REASON_NO_AGENT => {
            HttpOut::json(
                409,
                json!({
                    "already": false,
                    "typ": declared_typ(&ctx, &inbound.to).map(|t| t.as_str().to_string()),
                    "status": "failed",
                    "reason": reason,
                    "hint": hint,
                }),
            )
        }
        Err(ReceiveError::Permanent { reason, hint }) if reason == REASON_HOST_DOWN => {
            HttpOut::json(
                503,
                json!({
                    "already": false,
                    "typ": declared_typ(&ctx, &inbound.to).map(|t| t.as_str().to_string()),
                    "status": "failed",
                    "reason": reason,
                    "hint": hint,
                }),
            )
        }
        Err(ReceiveError::Permanent { reason, hint }) if reason == REASON_RATE_LIMITED => {
            HttpOut::json(
                429,
                json!({
                    "already": false,
                    "typ": declared_typ(&ctx, &inbound.to).map(|t| t.as_str().to_string()),
                    "status": "failed",
                    "reason": reason,
                    "hint": hint,
                }),
            )
        }
        Err(ReceiveError::Permanent { reason, hint }) => HttpOut::json(
            400,
            json!({
                "already": false,
                "status": "failed",
                "reason": reason,
                "hint": hint,
            }),
        ),
        Err(ReceiveError::Mailbox(err)) => HttpOut::json(500, json!({"error": err.to_string()})),
    }
}

pub fn handle_http(
    state: &AgentState,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> HttpOut {
    let path = path.split('?').next().unwrap_or(path);
    match (method, path) {
        ("GET", "/health") => HttpOut::json(200, json!({"ok": true})),
        ("GET", "/p5/whoami") => HttpOut::json(
            200,
            json!({
                "product": PRODUCT,
                "command": COMMAND,
                "site": SITE,
                "typ": state.our_typ(),
            }),
        ),
        ("POST", "/p5/msg") => handle_msg(state, headers, body),
        _ => HttpOut::json(404, json!({"error":"not_found"})),
    }
}

pub fn tls_paths_from_env() -> Result<Option<(PathBuf, PathBuf)>, String> {
    let cert = std::env::var_os("P5_TLS_CERT").map(PathBuf::from);
    let key = std::env::var_os("P5_TLS_KEY").map(PathBuf::from);
    match (cert, key) {
        (None, None) => Ok(None),
        (Some(cert), Some(key)) if cert.as_os_str().is_empty() && key.as_os_str().is_empty() => {
            Ok(None)
        }
        (Some(cert), Some(key)) if cert.exists() && key.exists() => Ok(Some((cert, key))),
        (Some(_), Some(_)) => Err("P5_TLS_CERT / P5_TLS_KEY must both exist".into()),
        _ => Err("set both P5_TLS_CERT and P5_TLS_KEY, or neither".into()),
    }
}

/// Env wins; otherwise `~/.postal/tunnel/{cert,key}.pem` after a broker issue.
pub fn tls_paths(root: &Path) -> Result<Option<(PathBuf, PathBuf)>, String> {
    if let Some(pair) = tls_paths_from_env()? {
        return Ok(Some(pair));
    }
    let cert = root.join("tunnel").join("cert.pem");
    let key = root.join("tunnel").join("key.pem");
    if cert.is_file() && key.is_file() {
        return Ok(Some((cert, key)));
    }
    Ok(None)
}

/// Loopback HTTP server. TLS is rustls 0.23 (ring 0.17); plaintext is tiny_http.
pub enum HttpServer {
    Plain(Server),
    Tls {
        listener: TcpListener,
        config: Arc<ServerConfig>,
    },
}

impl HttpServer {
    pub fn unblock(&self) {
        match self {
            Self::Plain(s) => s.unblock(),
            Self::Tls { listener, .. } => {
                let _ = listener.set_nonblocking(true);
                if let Ok(addr) = listener.local_addr() {
                    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(80));
                }
            }
        }
    }
}

fn ssl_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("read P5_TLS_CERT: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse P5_TLS_CERT: {e}"))?;
    if certs.is_empty() {
        return Err("P5_TLS_CERT has no certificates".into());
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("read P5_TLS_KEY: {e}"))?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls cert/key: {e}"))?;
    Ok(Arc::new(cfg))
}

pub fn bind_http(
    addr: SocketAddr,
    tls: Option<Arc<ServerConfig>>,
) -> Result<(HttpServer, SocketAddr), String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("http bind {addr}: {e}"))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("http local addr: {e}"))?;
    let server = match tls {
        Some(config) => HttpServer::Tls { listener, config },
        None => {
            let server =
                Server::from_listener(listener, None).map_err(|e| format!("http server: {e}"))?;
            HttpServer::Plain(server)
        }
    };
    Ok((server, local))
}

pub fn serve_http(server: Arc<HttpServer>, state: Arc<AgentState>) {
    match &*server {
        HttpServer::Plain(plain) => serve_plain(plain, state),
        HttpServer::Tls { listener, config } => serve_tls(listener, config, state),
    }
}

fn serve_plain(server: &Server, state: Arc<AgentState>) {
    while !state.stop.load(Ordering::Relaxed) {
        match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(mut request)) => {
                let method = method_str(request.method());
                let url = request.url().to_string();
                let path = url.split('?').next().unwrap_or(&url);
                let headers: Vec<(String, String)> = request
                    .headers()
                    .iter()
                    .map(|h| {
                        (
                            h.field.as_str().as_str().to_string(),
                            h.value.as_str().to_string(),
                        )
                    })
                    .collect();
                let is_msg = method == "POST" && path == "/p5/msg";
                if is_msg {
                    if let Err(out) = authorize_msg(&state, &headers) {
                        reject_skip_entity(request, out);
                        continue;
                    }
                    if let Err(out) = check_post_length(request.body_length()) {
                        reject_skip_entity(request, out);
                        continue;
                    }
                }
                let cap = match request.body_length() {
                    Some(n) if n > MAX_POST_BYTES => {
                        reject_skip_entity(
                            request,
                            HttpOut::json(413, json!({"error":"too_large"})),
                        );
                        continue;
                    }
                    Some(n) => n,
                    None if is_msg => {
                        reject_skip_entity(
                            request,
                            HttpOut::json(413, json!({"error":"too_large"})),
                        );
                        continue;
                    }
                    None => 0,
                };
                let mut body = Vec::new();
                let mut limited = Read::take(request.as_reader(), cap as u64);
                if Read::read_to_end(&mut limited, &mut body).is_err() {
                    respond(request, HttpOut::json(400, json!({"error":"bad_request"})));
                    continue;
                }
                let out = handle_http(&state, &method, &url, &headers, &body);
                respond(request, out);
            }
            Ok(None) => {}
            Err(_) => {
                if state.stop.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
    }
}

fn serve_tls(listener: &TcpListener, config: &Arc<ServerConfig>, state: Arc<AgentState>) {
    let _ = listener.set_nonblocking(true);
    while !state.stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((tcp, _)) => {
                let config = Arc::clone(config);
                let state = Arc::clone(&state);
                std::thread::spawn(move || handle_tls_conn(tcp, config, state));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread_sleep();
            }
            Err(_) => {
                if state.stop.load(Ordering::Relaxed) {
                    break;
                }
                thread_sleep();
            }
        }
    }
}

fn handle_tls_conn(tcp: TcpStream, config: Arc<ServerConfig>, state: Arc<AgentState>) {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_read_timeout(Some(TLS_IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(TLS_IO_TIMEOUT));
    let Ok(conn) = ServerConnection::new(config) else {
        return;
    };
    let mut stream = StreamOwned::new(conn, tcp);
    match read_http_request(&mut stream) {
        Ok((method, url, headers, body)) => {
            let out = handle_http(&state, &method, &url, &headers, &body);
            let _ = write_http_response(&mut stream, &out);
        }
        Err(out) => {
            let _ = write_http_response(&mut stream, &out);
        }
    }
}

fn thread_sleep() {
    std::thread::sleep(Duration::from_millis(50));
}

fn read_http_request<R: Read>(
    r: &mut R,
) -> Result<(String, String, Vec<(String, String)>, Vec<u8>), HttpOut> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = r
            .read(&mut tmp)
            .map_err(|_| HttpOut::json(400, json!({"error":"bad_request"})))?;
        if n == 0 {
            return Err(HttpOut::json(400, json!({"error":"bad_request"})));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 64 * 1024 {
            return Err(HttpOut::json(431, json!({"error":"too_large"})));
        }
    };
    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let req = lines.next().unwrap_or("");
    let mut parts = req.splitn(3, ' ');
    let method = parts.next().unwrap_or("").to_string();
    let url = parts.next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse().ok();
            }
            headers.push((k.to_string(), v.to_string()));
        }
    }
    let is_msg = method == "POST" && url.split('?').next().unwrap_or(&url) == "/p5/msg";
    let cap = match content_len {
        Some(n) if n > MAX_POST_BYTES => {
            return Err(HttpOut::json(413, json!({"error":"too_large"})));
        }
        Some(n) => n,
        None if is_msg => return Err(HttpOut::json(413, json!({"error":"too_large"}))),
        None => 0,
    };
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < cap {
        let n = r
            .read(&mut tmp)
            .map_err(|_| HttpOut::json(400, json!({"error":"bad_request"})))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > MAX_POST_BYTES {
            return Err(HttpOut::json(413, json!({"error":"too_large"})));
        }
    }
    body.truncate(cap);
    Ok((method, url, headers, body))
}

fn write_http_response<W: Write>(w: &mut W, out: &HttpOut) -> std::io::Result<()> {
    let reason = match out.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        out.status,
        out.body.len()
    );
    w.write_all(head.as_bytes())?;
    w.write_all(out.body.as_bytes())?;
    w.flush()
}

fn check_post_length(len: Option<usize>) -> Result<usize, HttpOut> {
    match len {
        Some(n) if n <= MAX_POST_BYTES => Ok(n),
        _ => Err(HttpOut::json(413, json!({"error":"too_large"}))),
    }
}

/// Consume the declared entity so keep-alive cannot parse leftover JSON as the next request.
fn drain_entity(request: &mut tiny_http::Request) {
    let cap = request.body_length().unwrap_or(0).min(MAX_POST_BYTES) as u64;
    if cap == 0 {
        return;
    }
    let mut limited = request.as_reader().take(cap);
    let _ = std::io::copy(&mut limited, &mut std::io::sink());
}

fn close_header() -> Header {
    Header::from_bytes(&b"Connection"[..], &b"close"[..]).expect("header")
}

fn reject_skip_entity(mut request: tiny_http::Request, out: HttpOut) {
    let declared = request.body_length();
    drain_entity(&mut request);
    match declared {
        Some(n) if n <= MAX_POST_BYTES => respond(request, out),
        _ => respond_close(request, out),
    }
}

fn respond(request: tiny_http::Request, out: HttpOut) {
    let _ = request.respond(
        Response::from_string(out.body)
            .with_status_code(StatusCode(out.status))
            .with_header(json_header()),
    );
}

fn respond_close(request: tiny_http::Request, out: HttpOut) {
    let _ = request.respond(
        Response::from_string(out.body)
            .with_status_code(StatusCode(out.status))
            .with_header(json_header())
            .with_header(close_header()),
    );
}

fn method_str(method: &Method) -> String {
    match method {
        Method::Get => "GET".into(),
        Method::Post => "POST".into(),
        Method::Put => "PUT".into(),
        Method::Delete => "DELETE".into(),
        Method::Head => "HEAD".into(),
        Method::Options => "OPTIONS".into(),
        Method::Patch => "PATCH".into(),
        other => other.to_string(),
    }
}

fn json_header() -> Header {
    Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).expect("header")
}

pub fn load_ssl_from_env() -> Result<Option<Arc<ServerConfig>>, String> {
    load_ssl(&p5_core::default_root())
}

pub fn load_ssl(root: &Path) -> Result<Option<Arc<ServerConfig>>, String> {
    match tls_paths(root)? {
        Some((cert, key)) => ssl_config(&cert, &key).map(Some),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{IpAddr, TcpStream};
    use std::thread;
    use std::time::Duration;

    use std::net::TcpListener;

    use p5_core::{HomeRow, Homes, Mailbox, PeerType, Roster, RosterEntry, ToolFlags, Trust};
    use p5_crypto::{proof_create, KeyPair};
    use p5_plane::{PairView, PostalFile};

    use crate::session_map::LiveSession;

    fn addr(s: &str) -> PostalAddr {
        s.parse().unwrap()
    }

    fn home_row() -> HomeRow {
        HomeRow {
            address: addr("scout::acme.postal.bot"),
            session_id: Some("sess-1".into()),
            cwd: PathBuf::from("/srv/scout"),
            inbox_root: None,
            launch: vec!["claude".into()],
            harness: Some("claude".into()),
            terminal: None,
            tools: ToolFlags {
                files: false,
                live_inject: true,
                wake: true,
            },
            enrolled_host: "acme.postal.bot".into(),
        }
    }

    fn state_with_home(root: &Path, secret: Option<&str>) -> AgentState {
        let mut homes = Homes::new();
        homes.insert(home_row()).unwrap();
        homes.save(root).unwrap();
        AgentState::new(
            root,
            "127.0.0.1:0".parse().unwrap(),
            secret.map(str::to_string),
        )
    }

    #[test]
    fn configured_secret_does_not_open_shared_context() {
        // Held mail and proof-signed mail build their context here. A secret
        // on the box must not skip pairing for them; only the request that
        // carried the header does (handle_msg).
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with_home(tmp.path(), Some("s3cret"));
        assert!(!state.context().unwrap().dev_secret);
    }

    #[test]
    fn refuse_unspecified_and_public_bind() {
        for raw in ["0.0.0.0:8443", "[::]:8443", "1.2.3.4:8443", "8.8.8.8:18765"] {
            match parse_http_bind(Some(raw)) {
                Err(BindError::NotLoopback(addr)) => {
                    assert!(!addr.ip().is_loopback(), "{raw}");
                    match addr.ip() {
                        IpAddr::V4(ip) => assert!(ip.is_unspecified() || !ip.is_loopback()),
                        IpAddr::V6(ip) => assert!(ip.is_unspecified() || !ip.is_loopback()),
                    }
                }
                other => panic!("{raw}: expected NotLoopback, got {other:?}"),
            }
        }
    }

    #[test]
    fn allow_loopback_default_and_dev_port() {
        assert_eq!(
            parse_http_bind(None).unwrap(),
            "127.0.0.1:8443".parse().unwrap()
        );
        assert_eq!(
            parse_http_bind(Some("127.0.0.1:18765")).unwrap(),
            "127.0.0.1:18765".parse().unwrap()
        );
        assert_eq!(
            parse_http_bind(Some("[::1]:8443")).unwrap(),
            "[::1]:8443".parse().unwrap()
        );
    }

    #[test]
    fn health_and_whoami() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with_home(tmp.path(), Some("s3cret"));
        let health = handle_http(&state, "GET", "/health", &[], b"");
        assert_eq!(health.status, 200);
        let v: Value = serde_json::from_str(&health.body).unwrap();
        assert_eq!(v["ok"], true);

        let who = handle_http(&state, "GET", "/p5/whoami", &[], b"");
        assert_eq!(who.status, 200);
        let v: Value = serde_json::from_str(&who.body).unwrap();
        assert_eq!(v["product"], "Postal");
        assert_eq!(v["command"], "p5");
        assert_eq!(v["site"], "postal.bot");
        assert_eq!(v["typ"], "session");
    }

    fn msg_headers(secret: &str, id: &str) -> Vec<(String, String)> {
        vec![
            (DEV_SECRET_HEADER.into(), secret.into()),
            (IDEMPOTENCY_HEADER.into(), id.into()),
        ]
    }

    fn sample_msg(id: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "to": "scout",
            "from": "jarvis::other.postal.bot",
            "id": id,
            "wake": true,
            "mode": "live",
            "body": "hello scout",
        }))
        .unwrap()
    }

    const SAMPLE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

    #[test]
    fn post_msg_writes_inbox_and_dedupes() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with_home(tmp.path(), Some("s3cret"));
        let headers = msg_headers("s3cret", SAMPLE_ID);
        let first = handle_http(&state, "POST", "/p5/msg", &headers, &sample_msg(SAMPLE_ID));
        assert_eq!(first.status, 200, "{}", first.body);
        let v: Value = serde_json::from_str(&first.body).unwrap();
        assert_eq!(v["already"], false);
        assert_eq!(v["status"], "delivered");
        assert_eq!(v["typ"], "session");

        let mb = Mailbox::new(tmp.path());
        let item = mb.read_inbox(SAMPLE_ID).unwrap();
        assert_eq!(item.body, "hello scout");
        assert_eq!(item.from, addr("jarvis::other.postal.bot"));

        let second = handle_http(&state, "POST", "/p5/msg", &headers, &sample_msg(SAMPLE_ID));
        assert_eq!(second.status, 200, "{}", second.body);
        let v: Value = serde_json::from_str(&second.body).unwrap();
        assert_eq!(v["already"], true);
        assert_eq!(v["status"], "delivered");
        assert_eq!(mb.read_inbox(SAMPLE_ID).unwrap().body, "hello scout");
    }

    #[test]
    fn post_msg_wrong_or_missing_secret_is_401() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with_home(tmp.path(), Some("s3cret"));
        let body = sample_msg(SAMPLE_ID);

        let missing = handle_http(&state, "POST", "/p5/msg", &[], &body);
        assert_eq!(missing.status, 401);

        let wrong = handle_http(
            &state,
            "POST",
            "/p5/msg",
            &[("x-p5-dev-secret".into(), "nope".into())],
            &body,
        );
        assert_eq!(wrong.status, 401);
        assert!(Mailbox::new(tmp.path())
            .list_inbox(None, None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn post_msg_to_a_stood_down_handle_is_503_host_down_and_stores_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with_home(tmp.path(), Some("s3cret"));
        let mut adopted = p5_core::Adopted::default();
        adopted.handles.insert(
            "scout::acme.postal.bot".into(),
            p5_core::StandDown { by: "k2".into(), since: 1, key_exported_at: None },
        );
        adopted.save(tmp.path()).unwrap();
        let headers = msg_headers("s3cret", SAMPLE_ID);
        let out = handle_http(&state, "POST", "/p5/msg", &headers, &sample_msg(SAMPLE_ID));
        assert_eq!(out.status, 503, "{}", out.body);
        let v: Value = serde_json::from_str(&out.body).unwrap();
        assert_eq!(v["reason"], "host_down");
        assert!(Mailbox::new(tmp.path())
            .list_inbox(None, None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn post_msg_rejects_when_secret_unset() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with_home(tmp.path(), None);
        let headers = msg_headers("s3cret", SAMPLE_ID);
        let out = handle_http(&state, "POST", "/p5/msg", &headers, &sample_msg(SAMPLE_ID));
        assert_eq!(out.status, 401);
    }

    #[test]
    fn post_msg_rejects_missing_or_huge_content_length() {
        assert_eq!(check_post_length(None).unwrap_err().status, 413);
        assert_eq!(
            check_post_length(Some(MAX_POST_BYTES + 1))
                .unwrap_err()
                .status,
            413
        );
        assert_eq!(check_post_length(Some(8)).unwrap(), 8);
    }

    #[test]
    fn context_shares_session_map() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AgentState::new(
            tmp.path(),
            "127.0.0.1:0".parse().unwrap(),
            Some("s3cret".into()),
        );
        state.sessions.lock().unwrap().insert(
            addr("scout::acme.postal.bot"),
            LiveSession {
                session_id: "live-9".into(),
                ready: true,
            },
        );
        let ctx = state.context().unwrap();
        assert_eq!(
            ctx.live_session(&addr("scout::acme.postal.bot"))
                .unwrap()
                .session_id,
            "live-9"
        );
        ctx.sessions.lock().unwrap().insert(
            addr("scout::acme.postal.bot"),
            LiveSession {
                session_id: "live-10".into(),
                ready: true,
            },
        );
        assert_eq!(
            state
                .sessions
                .lock()
                .unwrap()
                .get(&addr("scout::acme.postal.bot"))
                .unwrap()
                .session_id,
            "live-10"
        );
    }

    fn save_trusted_peer(root: &Path, from: &str, kp: &KeyPair) {
        save_peer(root, from, kp, Trust::Trusted);
    }

    fn save_peer(root: &Path, from: &str, kp: &KeyPair, trust: Trust) {
        let mut roster = Roster::load(root).unwrap();
        roster.insert(
            addr(from),
            RosterEntry {
                typ: PeerType::Session,
                fingerprint: kp.fingerprint(),
                public_key_pem: kp.public_key_pem(),
                trust,
                pair_id: "p1".into(),
                sand_uuid: None,
                tools: ToolFlags::default(),
                pending_key: None,
            },
        );
        roster.save(root).unwrap();
    }

    fn proof_headers(kp: &KeyPair, body: &[u8], id: &str) -> Vec<(String, String)> {
        let sha = p5_live::sha256_hex(body);
        let ts = "1710000000";
        let nonce = "n1";
        let proof = proof_create(kp, "POST", p5_live::MSG_PATH, &sha, ts, nonce).unwrap();
        let hex = p5_live::to_hex(&proof);
        vec![
            (p5_live::PROOF_HEADER.into(), hex.clone()),
            (p5_live::TIMESTAMP_HEADER.into(), ts.into()),
            (p5_live::NONCE_HEADER.into(), nonce.into()),
            (
                "authorization".into(),
                format!("{} {hex}", p5_live::AUTH_SCHEME),
            ),
            (IDEMPOTENCY_HEADER.into(), id.into()),
        ]
    }

    #[test]
    fn post_msg_accepts_pairing_proof_without_secret() {
        let tmp = tempfile::tempdir().unwrap();
        let kp = KeyPair::generate();
        save_trusted_peer(tmp.path(), "jarvis::other.postal.bot", &kp);
        let state = state_with_home(tmp.path(), None);
        let body = sample_msg(SAMPLE_ID);
        let headers = proof_headers(&kp, &body, SAMPLE_ID);
        let out = handle_http(&state, "POST", "/p5/msg", &headers, &body);
        assert_eq!(out.status, 200, "{}", out.body);
        let item = Mailbox::new(tmp.path()).read_inbox(SAMPLE_ID).unwrap();
        assert_eq!(item.body, "hello scout");
        assert_eq!(item.from, addr("jarvis::other.postal.bot"));
    }

    #[test]
    fn a_stranger_cannot_tell_a_stood_down_handle_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with_home(tmp.path(), None);
        let body = sample_msg(SAMPLE_ID);
        let stranger = KeyPair::generate();
        let headers = proof_headers(&stranger, &body, SAMPLE_ID);
        let before = handle_http(&state, "POST", "/p5/msg", &headers, &body);
        let mut adopted = p5_core::Adopted::default();
        adopted.handles.insert(
            "scout::acme.postal.bot".into(),
            p5_core::StandDown { by: "k2".into(), since: 1, key_exported_at: None },
        );
        adopted.save(tmp.path()).unwrap();
        let state = state_with_home(tmp.path(), None);
        let after = handle_http(&state, "POST", "/p5/msg", &headers, &body);
        // Same answer as for a handle that isn't stood down.
        assert_eq!((after.status, &after.body), (before.status, &before.body));
        assert_eq!(after.status, 401, "{}", after.body);
        // A friend is told to hold.
        let friend = KeyPair::generate();
        save_trusted_peer(tmp.path(), "jarvis::other.postal.bot", &friend);
        let state = state_with_home(tmp.path(), None);
        let ok = proof_headers(&friend, &body, SAMPLE_ID);
        let out = handle_http(&state, "POST", "/p5/msg", &ok, &body);
        assert_eq!(out.status, 503, "{}", out.body);
        let v: Value = serde_json::from_str(&out.body).unwrap();
        assert_eq!(v["reason"], "host_down");
    }

    #[test]
    fn post_msg_proof_unknown_or_bad_sig_is_not_connected() {
        let tmp = tempfile::tempdir().unwrap();
        let kp = KeyPair::generate();
        let state = state_with_home(tmp.path(), None);
        let body = sample_msg(SAMPLE_ID);
        let headers = proof_headers(&kp, &body, SAMPLE_ID);
        let unknown = handle_http(&state, "POST", "/p5/msg", &headers, &body);
        assert_eq!(unknown.status, 401, "{}", unknown.body);
        let v: Value = serde_json::from_str(&unknown.body).unwrap();
        assert_eq!(v["reason"], "not_connected");

        save_trusted_peer(tmp.path(), "jarvis::other.postal.bot", &kp);
        let other = KeyPair::generate();
        let bad = proof_headers(&other, &body, SAMPLE_ID);
        let rejected = handle_http(&state, "POST", "/p5/msg", &bad, &body);
        assert_eq!(rejected.status, 401, "{}", rejected.body);
        let v: Value = serde_json::from_str(&rejected.body).unwrap();
        assert_eq!(v["reason"], "not_connected");
        assert!(Mailbox::new(tmp.path())
            .list_inbox(None, None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn post_msg_pulls_roster_after_website_accept() {
        let tmp = tempfile::tempdir().unwrap();
        let kp = KeyPair::generate();
        let pem = kp.public_key_pem();
        let friend = PairView {
            id: "pair-web".into(),
            from: "jarvis::other.postal.bot".into(),
            to: "scout::acme.postal.bot".into(),
            from_handle: Some("jarvis".into()),
            from_host: Some("other.postal.bot".into()),
            from_typ: Some(PeerType::Session),
            owner_email: None,
            owner_name: None,
            sas: Some("123456".into()),
            status: "trusted".into(),
            epoch: 0,
            public_key_pem: Some(pem.clone()),
            public_key_pem_camel: None,
            fingerprint: Some(kp.fingerprint()),
        };
        let payload = serde_json::to_string(&serde_json::json!({
            "inbox": [],
            "friends": [friend],
            "sent": [],
        }))
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let plane_addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        PostalFile {
            connect_token: Some("k2c_test".into()),
            plane_url: Some(format!("http://{plane_addr}")),
            ..PostalFile::default()
        }
        .save(tmp.path())
        .unwrap();

        let state = state_with_home(tmp.path(), None);
        let body = sample_msg(SAMPLE_ID);
        let headers = proof_headers(&kp, &body, SAMPLE_ID);
        let out = handle_http(&state, "POST", "/p5/msg", &headers, &body);
        assert_eq!(out.status, 200, "{}", out.body);
        let row = Roster::load(tmp.path())
            .unwrap()
            .get(&addr("jarvis::other.postal.bot"))
            .cloned()
            .expect("roster");
        assert_eq!(row.trust, Trust::Trusted);
        assert_eq!(row.public_key_pem, pem);
    }

    #[test]
    fn post_msg_untrusted_proof_is_403() {
        let tmp = tempfile::tempdir().unwrap();
        let kp = KeyPair::generate();
        save_peer(tmp.path(), "jarvis::other.postal.bot", &kp, Trust::Pending);
        let state = state_with_home(tmp.path(), None);
        let body = sample_msg(SAMPLE_ID);
        let headers = proof_headers(&kp, &body, SAMPLE_ID);
        let out = handle_http(&state, "POST", "/p5/msg", &headers, &body);
        assert_eq!(out.status, 403, "{}", out.body);
        let v: Value = serde_json::from_str(&out.body).unwrap();
        assert_eq!(v["reason"], "not_connected");
    }

    #[test]
    fn post_msg_no_homes_is_409() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AgentState::new(
            tmp.path(),
            "127.0.0.1:0".parse().unwrap(),
            Some("s3cret".into()),
        );
        let headers = msg_headers("s3cret", SAMPLE_ID);
        let body = serde_json::to_vec(&json!({
            "to": "scout::acme.postal.bot",
            "from": "jarvis::other.postal.bot",
            "id": SAMPLE_ID,
            "wake": true,
            "mode": "live",
            "body": "hello scout",
        }))
        .unwrap();
        let out = handle_http(&state, "POST", "/p5/msg", &headers, &body);
        assert_eq!(out.status, 409, "{}", out.body);
        let v: Value = serde_json::from_str(&out.body).unwrap();
        assert_eq!(v["reason"], "no_agent");
    }

    fn raw_http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.shutdown(std::net::Shutdown::Write).ok();
        let mut buf = String::new();
        s.read_to_string(&mut buf).unwrap();
        buf
    }

    #[test]
    fn tcp_health_whoami_and_msg() {
        let tmp = tempfile::tempdir().unwrap();
        let mut homes = Homes::new();
        homes.insert(home_row()).unwrap();
        homes.save(tmp.path()).unwrap();
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, addr) = bind_http(bind, None).unwrap();
        let state = Arc::new(AgentState::new(tmp.path(), addr, Some("s3cret".into())));
        let stop = Arc::clone(&state);
        let server = Arc::new(server);
        let serve = {
            let server = Arc::clone(&server);
            let state = Arc::clone(&state);
            thread::spawn(move || serve_http(server, state))
        };

        let health = raw_http(
            addr,
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        assert!(health.contains("200"), "{health}");
        assert!(
            health.contains("\"ok\":true") || health.contains("\"ok\": true"),
            "{health}"
        );

        let who = raw_http(
            addr,
            "GET /p5/whoami HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        assert!(who.contains("Postal"), "{who}");
        assert!(who.contains("p5"), "{who}");
        assert!(who.contains("postal.bot"), "{who}");

        let body = String::from_utf8(sample_msg(SAMPLE_ID)).unwrap();
        let req = format!(
            "POST /p5/msg HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nx-p5-dev-secret: s3cret\r\nIdempotency-Key: {SAMPLE_ID}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let resp = raw_http(addr, &req);
        assert!(resp.contains("200"), "{resp}");
        assert!(
            resp.contains("\"already\":false") || resp.contains("\"already\": false"),
            "{resp}"
        );

        let resp2 = raw_http(addr, &req);
        assert!(resp2.contains("200"), "{resp2}");
        assert!(
            resp2.contains("\"already\":true") || resp2.contains("\"already\": true"),
            "{resp2}"
        );

        let bad = format!(
            "POST /p5/msg HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nx-p5-dev-secret: wrong\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let unauthorized = raw_http(addr, &bad);
        assert!(unauthorized.contains("401"), "{unauthorized}");

        stop.stop.store(true, Ordering::Relaxed);
        server.unblock();
        serve.join().unwrap();
    }

    #[test]
    fn tls_health() {
        let tmp = tempfile::tempdir().unwrap();
        let mut homes = Homes::new();
        homes.insert(home_row()).unwrap();
        homes.save(tmp.path()).unwrap();
        let tunnel = tmp.path().join("tunnel");
        std::fs::create_dir_all(&tunnel).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(tunnel.join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(tunnel.join("key.pem"), key.serialize_pem()).unwrap();
        let tls = load_ssl(tmp.path()).unwrap().expect("tls");
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, addr) = bind_http(bind, Some(tls)).unwrap();
        let state = Arc::new(AgentState::new(tmp.path(), addr, Some("s3cret".into())));
        let stop = Arc::clone(&state);
        let server = Arc::new(server);
        let serve = {
            let server = Arc::clone(&server);
            let state = Arc::clone(&state);
            thread::spawn(move || serve_http(server, state))
        };

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                cert.der().as_ref().to_vec(),
            ))
            .unwrap();
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(cfg),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        {
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut buf = Vec::new();
            let _ = tls.read_to_end(&mut buf);
            let body = String::from_utf8_lossy(&buf);
            assert!(body.contains("200"), "{body}");
            assert!(
                body.contains("\"ok\":true") || body.contains("\"ok\": true"),
                "{body}"
            );
        }

        stop.stop.store(true, Ordering::Relaxed);
        server.unblock();
        serve.join().unwrap();
    }

    #[test]
    fn tls_stalled_client_does_not_block_others() {
        let tmp = tempfile::tempdir().unwrap();
        let mut homes = Homes::new();
        homes.insert(home_row()).unwrap();
        homes.save(tmp.path()).unwrap();
        let tunnel = tmp.path().join("tunnel");
        std::fs::create_dir_all(&tunnel).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(tunnel.join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(tunnel.join("key.pem"), key.serialize_pem()).unwrap();
        let tls = load_ssl(tmp.path()).unwrap().expect("tls");
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, addr) = bind_http(bind, Some(tls)).unwrap();
        let state = Arc::new(AgentState::new(tmp.path(), addr, Some("s3cret".into())));
        let stop = Arc::clone(&state);
        let server = Arc::new(server);
        let serve = {
            let server = Arc::clone(&server);
            let state = Arc::clone(&state);
            thread::spawn(move || serve_http(server, state))
        };

        let _stalled = TcpStream::connect(addr).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                cert.der().as_ref().to_vec(),
            ))
            .unwrap();
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(cfg),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        {
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut buf = Vec::new();
            let _ = tls.read_to_end(&mut buf);
            let body = String::from_utf8_lossy(&buf);
            assert!(body.contains("200"), "{body}");
            assert!(
                body.contains("\"ok\":true") || body.contains("\"ok\": true"),
                "{body}"
            );
        }

        stop.stop.store(true, Ordering::Relaxed);
        server.unblock();
        serve.join().unwrap();
    }

    fn read_one_http(s: &mut TcpStream) -> String {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(s);
        let mut headers = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            headers.push_str(&line);
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        let len = headers
            .lines()
            .find_map(|l| {
                l.split_once(':').and_then(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then_some(v.trim().parse::<usize>().unwrap_or(0))
                })
            })
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        headers.push_str(&String::from_utf8_lossy(&body));
        headers
    }

    #[test]
    fn unauthorized_post_drains_entity_for_keepalive() {
        let tmp = tempfile::tempdir().unwrap();
        let mut homes = Homes::new();
        homes.insert(home_row()).unwrap();
        homes.save(tmp.path()).unwrap();
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, addr) = bind_http(bind, None).unwrap();
        let state = Arc::new(AgentState::new(tmp.path(), addr, Some("s3cret".into())));
        let stop = Arc::clone(&state);
        let server = Arc::new(server);
        let serve = {
            let server = Arc::clone(&server);
            let state = Arc::clone(&state);
            thread::spawn(move || serve_http(server, state))
        };

        let body = String::from_utf8(sample_msg(SAMPLE_ID)).unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "POST /p5/msg HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nx-p5-dev-secret: wrong\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let first = read_one_http(&mut s);
        assert!(first.contains("401"), "{first}");

        s.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let second = read_one_http(&mut s);
        assert!(second.contains("200"), "{second}");
        assert!(
            second.contains("\"ok\":true") || second.contains("\"ok\": true"),
            "{second}"
        );

        stop.stop.store(true, Ordering::Relaxed);
        server.unblock();
        serve.join().unwrap();
    }

    fn turn_state(root: &Path, secret: Option<&str>, sand: &crate::turn::MockSand) -> AgentState {
        let mut state = state_with_home(root, secret);
        state.our_typ = Some(PeerType::Turn);
        state.turn = sand.config();
        state
    }

    #[test]
    fn whoami_reports_turn_from_config() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let state = turn_state(tmp.path(), Some("s3cret"), &sand);
        let who = handle_http(&state, "GET", "/p5/whoami", &[], b"");
        assert_eq!(who.status, 200);
        let v: Value = serde_json::from_str(&who.body).unwrap();
        assert_eq!(v["typ"], "turn");
        assert_eq!(v["product"], "Postal");
        assert_eq!(v["command"], "p5");
    }

    #[test]
    fn post_msg_turn_sendprompt_and_host_down() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let state = turn_state(tmp.path(), Some("s3cret"), &sand);
        let headers = msg_headers("s3cret", SAMPLE_ID);
        let first = handle_http(&state, "POST", "/p5/msg", &headers, &sample_msg(SAMPLE_ID));
        assert_eq!(first.status, 200, "{}", first.body);
        let v: Value = serde_json::from_str(&first.body).unwrap();
        assert_eq!(v["already"], false);
        assert_eq!(v["status"], "delivered");
        assert_eq!(v["typ"], "turn");
        assert_eq!(sand.prompts.lock().unwrap().len(), 1);
        assert_eq!(
            sand.prompts.lock().unwrap()[0]["prompt"],
            "[postal jarvis::other.postal.bot]\n> hello scout"
        );

        let down = crate::turn::MockSand::spawn(503, 200);
        let mut dead = state_with_home(tmp.path(), Some("s3cret"));
        dead.our_typ = Some(PeerType::Turn);
        dead.turn = down.config();
        let id2 = "01ARZ3NDEKTSV4RRFFQ69G5FB0";
        let headers2 = msg_headers("s3cret", id2);
        let body2 = serde_json::to_vec(&json!({
            "to": "scout",
            "from": "jarvis::other.postal.bot",
            "id": id2,
            "wake": true,
            "mode": "live",
            "body": "later",
        }))
        .unwrap();
        let out = handle_http(&dead, "POST", "/p5/msg", &headers2, &body2);
        assert_eq!(out.status, 503, "{}", out.body);
        let v: Value = serde_json::from_str(&out.body).unwrap();
        assert_eq!(v["reason"], "host_down");
        assert!(down.prompts.lock().unwrap().is_empty());
    }

    #[test]
    fn post_msg_turn_rate_limit_429() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let state = turn_state(tmp.path(), Some("s3cret"), &sand);
        for i in 0..12u32 {
            let id = format!("01ARZ3NDEKTSV4RRFFQ69G5F{i:02}");
            let headers = msg_headers("s3cret", &id);
            let body = serde_json::to_vec(&json!({
                "to": "scout",
                "from": "jarvis::other.postal.bot",
                "id": id,
                "wake": true,
                "mode": "live",
                "body": "n",
            }))
            .unwrap();
            let out = handle_http(&state, "POST", "/p5/msg", &headers, &body);
            assert_eq!(out.status, 200, "{}", out.body);
        }
        let id = "01ARZ3NDEKTSV4RRFFQ69G5F99";
        let headers = msg_headers("s3cret", id);
        let body = serde_json::to_vec(&json!({
            "to": "scout",
            "from": "jarvis::other.postal.bot",
            "id": id,
            "wake": true,
            "mode": "live",
            "body": "overflow",
        }))
        .unwrap();
        let out = handle_http(&state, "POST", "/p5/msg", &headers, &body);
        assert_eq!(out.status, 429, "{}", out.body);
        let v: Value = serde_json::from_str(&out.body).unwrap();
        assert_eq!(v["reason"], "rate_limited");
        assert_eq!(sand.prompts.lock().unwrap().len(), 12);
    }
}
