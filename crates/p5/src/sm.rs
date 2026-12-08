//! Sender SM + local session / turn receiver SM.
//!
//! Local dest = a HomeRow for the address or `P5_LOCAL_RECV=1` (UDS / in-process
//! receiver). Remote dest = `POST https://<host>/p5/msg` with pairing-key proof.
//! `P5_HOLD=1` then HOLDs on a definite miss. Loopback inbound reuses
//! [`receive_msg`]. Type `turn` is HTTP sendPrompt on the loopback gateway —
//! never a PTY.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use p5_core::{
    default_root, Adopted, DeliveryMode, DeliveryStatus, HomeRow, Homes, MailItem, Mailbox, MailboxError,
    PeerType, PostalAddr, ReceiveRequest, Roster, SendRequest, StoreError, Trust, EXIT_GATED,
    MAX_BODY_BYTES,
};
use p5_crypto::KeyPair;
use p5_live::{LiveClient, LiveRequest, LiveResult};
use serde::{Deserialize, Serialize};

use crate::last_mile::{self, LastMile};
use crate::session_map::SessionMap;
use crate::turn::{self, TurnConfig, TurnLimiter};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_USAGE: i32 = 2;

pub const REASON_BAD_ADDRESS: &str = "bad_address";
pub const REASON_NO_AGENT: &str = "no_agent";
pub const REASON_NOT_CONNECTED: &str = "not_connected";
pub const REASON_DORMANT_NO_WAKE: &str = "dormant_no_wake";
pub const REASON_GATED: &str = "gated";
pub const REASON_TOO_LARGE: &str = "too_large";
pub const REASON_NO_IDENTITY: &str = "no_identity";
pub const REASON_ERROR: &str = "error";
pub const REASON_HOST_DOWN: &str = "host_down";
pub const REASON_RATE_LIMITED: &str = "rate_limited";
pub const REASON_QUOTA: &str = "quota";
/// S7: another host (K2) adopted this handle; p5 stands down for it.
pub const REASON_STOOD_DOWN: &str = "stood_down";

/// CLI / test input for [`send_msg`].
#[derive(Debug, Clone)]
pub struct MsgRequest {
    pub to: String,
    pub body: String,
    pub no_wake: bool,
    /// CLI process cwd (agent UDS must not use the daemon's cwd).
    pub cwd: Option<PathBuf>,
    /// CLI process session ids (K2_SESSION_ID / GROK_SESSION_ID / …).
    pub session_ids: Vec<String>,
}

impl MsgRequest {
    /// Stamp cwd + session env from *this* process (the invoking CLI).
    pub fn capture_caller(mut self) -> Self {
        self.session_ids = caller_session_ids();
        if self.cwd.is_none() {
            self.cwd = std::env::current_dir().ok();
        }
        self
    }
}

/// PRD §6 `--json` object. `success` matches exit 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsgResponse {
    pub success: bool,
    pub id: Option<String>,
    pub to: Option<String>,
    pub status: Option<String>,
    pub target_session_id: Option<String>,
    pub attempts: u32,
    pub reason: Option<String>,
    pub hint: Option<String>,
    pub woke: bool,
    pub wake_ms: Option<u64>,
    pub already: bool,
}

impl MsgResponse {
    pub fn exit_code(&self) -> i32 {
        if self.success {
            return EXIT_OK;
        }
        match self.reason.as_deref() {
            Some(REASON_BAD_ADDRESS) | Some(REASON_TOO_LARGE) => EXIT_USAGE,
            Some(REASON_GATED)
            | Some(REASON_NOT_CONNECTED)
            | Some(REASON_QUOTA)
            | Some(REASON_STOOD_DOWN) => EXIT_GATED,
            _ => EXIT_ERROR,
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("msg response is always valid JSON")
    }

    pub fn pretty_line(&self) -> String {
        let id = self.id.as_deref().unwrap_or("-");
        let status = self.status.as_deref().unwrap_or("failed");
        let to = self.to.as_deref().unwrap_or("-");
        match (self.reason.as_deref(), self.hint.as_deref()) {
            (Some(reason), Some(hint)) => format!("{id}  {status}  {to}  {reason}\n{hint}"),
            (Some(reason), None) => format!("{id}  {status}  {to}  {reason}"),
            (None, Some(hint)) => format!("{id}  {status}  {to}\n{hint}"),
            (None, None) => format!("{id}  {status}  {to}"),
        }
    }

    pub(crate) fn ok_status(
        id: String,
        to: &PostalAddr,
        status: DeliveryStatus,
        attempts: u32,
        target_session_id: Option<String>,
        already: bool,
    ) -> Self {
        Self {
            success: true,
            id: Some(id),
            to: Some(to.to_string()),
            status: Some(status.as_str().to_string()),
            target_session_id,
            attempts,
            reason: None,
            hint: None,
            woke: false,
            wake_ms: None,
            already,
        }
    }

    fn fail(
        id: Option<String>,
        to: Option<&PostalAddr>,
        status: Option<DeliveryStatus>,
        reason: &'static str,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            success: false,
            id,
            to: to.map(ToString::to_string),
            status: status.map(|s| s.as_str().to_string()),
            target_session_id: None,
            attempts: 0,
            reason: Some(reason.to_string()),
            hint: Some(hint.into()),
            woke: false,
            wake_ms: None,
            already: false,
        }
    }

    pub fn from_error(hint: impl Into<String>) -> Self {
        Self::fail(None, None, None, REASON_ERROR, hint)
    }
}

/// Disk + in-memory state for one `p5 msg` / receive.
#[derive(Debug, Clone)]
pub struct SmContext {
    pub mailbox: Mailbox,
    pub homes: Homes,
    /// S7 stand-downs. A stood-down handle is not local, not ours to send
    /// from, and never received for.
    pub adopted: Adopted,
    pub roster: Roster,
    /// Shared with the resident agent when one is running; never clone-and-forget.
    pub sessions: Arc<Mutex<SessionMap>>,
    /// `P5_LOCAL_RECV=1` — treat dest as this box even without a HomeRow.
    pub local_recv: bool,
    /// This one request carried the loopback dev secret header (set by
    /// `http.rs` per request, never from env). Skips the pairing check.
    pub dev_secret: bool,
    /// Advertised type for **this** agent (`P5_TYP` / config.toml). K22.
    pub our_typ: Option<PeerType>,
    pub turn: TurnConfig,
    pub turn_limiter: Arc<Mutex<TurnLimiter>>,
    /// `P5_HOLD=1` — live send + hold PUT after a definite miss.
    pub hold: bool,
    pub plane_url: String,
    pub plane_token: Option<String>,
    /// Test / override base for live `POST /p5/msg`.
    pub live_url: Option<String>,
    pub live_timeout: Duration,
    /// Outbound live POST. Tests inject a short timeout / test CA.
    pub live: LiveClient,
    /// Override `https://<host>` (mock HTTPS peer). Production is [`PostalAddr::live_base_url`].
    pub live_base: Option<String>,
    /// Harness adapters after inbox fsync. Off in unit tests.
    pub last_mile: LastMile,
    /// `GET /postal/usage` send gate. Off in `new()` (unit tests); `load()` uses [`crate::billing::enforce`].
    pub billing: bool,
}

impl SmContext {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            mailbox: Mailbox::new(&root),
            homes: Homes::new(),
            adopted: Adopted::default(),
            roster: Roster::new(),
            sessions: Arc::new(Mutex::new(SessionMap::new())),
            local_recv: false,
            dev_secret: false,
            our_typ: None,
            turn: TurnConfig::loopback_default(),
            turn_limiter: Arc::new(Mutex::new(TurnLimiter::new())),
            hold: false,
            plane_url: p5_plane::DEFAULT_PLANE_URL.to_string(),
            plane_token: None,
            live_url: None,
            live_timeout: Duration::from_secs(5),
            live: LiveClient::new(),
            live_base: None,
            last_mile: LastMile::default(),
            billing: false,
        }
    }

    pub fn load(root: impl Into<PathBuf>) -> Result<Self, SmError> {
        let mut ctx = Self::new(root);
        let root = ctx.mailbox.root();
        ctx.homes = Homes::load(root)?;
        // An unreadable adopted.json fails the load: closed, not open.
        ctx.adopted = Adopted::load(root)?;
        ctx.roster = Roster::load(root)?;
        ctx.local_recv = env_flag("P5_LOCAL_RECV");
        ctx.our_typ = load_our_typ(root);
        ctx.turn = TurnConfig::from_env();
        ctx.hold = env_flag("P5_HOLD");
        ctx.billing = crate::billing::enforce();
        if let Ok(cfg) = p5_plane::PlaneConfig::load(root) {
            ctx.plane_url = cfg.base_url;
            ctx.plane_token = cfg.token;
        }
        ctx.live_url = env_nonempty("P5_LIVE_URL");
        ctx.live_base = ctx.live_url.clone();
        ctx.last_mile.k2 = crate::k2::K2MsgClient::from_k2_home(root);
        Ok(ctx)
    }

    /// What we advertise on whoami / inbound branch. Never the sender's guess.
    pub fn our_declared_typ(&self) -> Option<PeerType> {
        if let Some(t) = self.our_typ {
            return Some(t);
        }
        self.homes.iter().next().map(|_| PeerType::Session)
    }

    pub fn load_default() -> Result<Self, SmError> {
        Self::load(default_root())
    }

    pub fn dest_is_local(&self, addr: &PostalAddr) -> bool {
        !self.adopted.is_stood_down(addr) && (self.local_recv || self.homes.get(addr).is_some())
    }

    pub fn live_session(&self, addr: &PostalAddr) -> Option<crate::session_map::LiveSession> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(addr)
            .cloned()
    }
}

#[derive(Debug)]
pub enum SmError {
    Mailbox(MailboxError),
    Store(StoreError),
    BadAddress(String),
    NoIdentity(String),
}

impl SmError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Mailbox(err) => err.exit_code(),
            Self::BadAddress(_) => EXIT_USAGE,
            _ => EXIT_ERROR,
        }
    }
}

impl fmt::Display for SmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mailbox(err) => write!(f, "{err}"),
            Self::Store(err) => write!(f, "{err}"),
            Self::BadAddress(msg) => write!(f, "{msg}"),
            Self::NoIdentity(dump) => write!(
                f,
                "From is this session's claimed handle, not --from\n{dump}"
            ),
        }
    }
}

impl std::error::Error for SmError {}

impl From<MailboxError> for SmError {
    fn from(err: MailboxError) -> Self {
        Self::Mailbox(err)
    }
}

impl From<StoreError> for SmError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

/// Stamp used on live inject (P5-7a). Inbox covers keep the original body.
#[allow(dead_code)]
pub fn fabric_stamp(from: &PostalAddr, body: &str) -> String {
    format!("[from {from}] {body}")
}

/// Sender SM: parse → sent queued first → local receiver or live HTTPS.
pub fn send_msg(ctx: &SmContext, req: &MsgRequest) -> Result<MsgResponse, SmError> {
    let default_host = ctx
        .homes
        .iter()
        .next()
        .map(|(_, row)| row.enrolled_host.clone());
    let to = match PostalAddr::parse(&req.to, default_host.as_deref()) {
        Ok(addr) => addr,
        Err(err) => {
            return Ok(MsgResponse::fail(
                None,
                None,
                None,
                REASON_BAD_ADDRESS,
                err.to_string(),
            ));
        }
    };

    let from = match resolve_from(ctx, req) {
        Ok(addr) => addr,
        Err(SmError::NoIdentity(dump)) => {
            return Ok(MsgResponse::fail(
                None,
                Some(&to),
                None,
                REASON_NO_IDENTITY,
                format!("From is this session's claimed handle, not --from\n{dump}"),
            ));
        }
        Err(SmError::BadAddress(msg)) => {
            return Ok(MsgResponse::fail(
                None,
                Some(&to),
                None,
                REASON_BAD_ADDRESS,
                msg,
            ));
        }
        Err(err) => return Err(err),
    };

    if let Some(sd) = ctx.adopted.get(&from) {
        return Ok(MsgResponse::fail(
            None,
            Some(&to),
            None,
            REASON_STOOD_DOWN,
            format!("{} sends for {from} now; p5 stood down for it", sd.by),
        ));
    }

    if ctx.billing {
        match crate::billing::collect_with(
            &ctx.mailbox,
            &ctx.homes,
            p5_plane::PlaneConfig {
                base_url: ctx.plane_url.clone(),
                token: ctx.plane_token.clone(),
                addr: None,
                typ: None,
                file: p5_plane::PostalFile::default(),
            },
        ) {
            Ok(report) if !crate::billing::allow_send(&report) => {
                return Ok(MsgResponse::fail(
                    None,
                    Some(&to),
                    None,
                    REASON_QUOTA,
                    crate::billing::quota_hint(&report),
                ));
            }
            Ok(_) => {}
            Err(err) => {
                return Ok(MsgResponse::fail(
                    None,
                    Some(&to),
                    None,
                    REASON_ERROR,
                    err.to_string(),
                ));
            }
        }
    }

    if req.body.len() as u64 > MAX_BODY_BYTES {
        return Ok(MsgResponse::fail(
            None,
            Some(&to),
            None,
            REASON_TOO_LARGE,
            format!(
                "message is {} bytes; v0 cap is {MAX_BODY_BYTES}",
                req.body.len()
            ),
        ));
    }

    let typ = declared_typ(ctx, &to);
    // Cover-only `p5 msg` is allowed when files are off.
    // Unknown typ is not declared session (K22). Mailbox still needs a
    // field; flush must call `declared_typ` again, never this snapshot.
    let item = match ctx.mailbox.enqueue(SendRequest {
        to: to.clone(),
        from: from.clone(),
        body: req.body.clone(),
        mode: DeliveryMode::Live,
        typ: typ.unwrap_or(PeerType::Session),
        files: Vec::new(),
        files_allowed: false,
        title: None,
    }) {
        Ok(item) => item,
        Err(MailboxError::TooLarge { size }) => {
            return Ok(MsgResponse::fail(
                None,
                Some(&to),
                None,
                REASON_TOO_LARGE,
                format!("message is {size} bytes; v0 cap is {MAX_BODY_BYTES}"),
            ));
        }
        Err(MailboxError::Gated) => {
            return Ok(MsgResponse::fail(
                None,
                Some(&to),
                None,
                REASON_GATED,
                "tools.files=off",
            ));
        }
        Err(MailboxError::Addr(err)) => {
            return Ok(MsgResponse::fail(
                None,
                Some(&to),
                None,
                REASON_BAD_ADDRESS,
                err.to_string(),
            ));
        }
        Err(err) => return Err(err.into()),
    };

    deliver_item(ctx, &item, &to, &from, &req.body, req.no_wake)
}

/// What one outbox flush did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FlushReport {
    pub tried: usize,
    pub delivered: usize,
    pub failed: usize,
    pub queued: usize,
    pub held: usize,
}

/// Retry every queued row that is due (F11). Same delivery as `p5 msg`.
/// A row that is still queued counts one attempt: backoff grows, and at
/// [`p5_core::MAX_AUTO_ATTEMPTS`] it becomes `failed` and leaves the outbox.
/// The sender's `--no-wake` isn't stored, so a retry may wake (the default).
pub fn flush_outbox(ctx: &SmContext, now: std::time::SystemTime) -> Result<FlushReport, SmError> {
    let mut report = FlushReport::default();
    for item in ctx.mailbox.due_outbox(now)? {
        report.tried += 1;
        // S7: mail queued before a stand-down must not go out signed with
        // the box key. The adopter sends for this handle now; fail the row
        // so it shows in `p5 sent` instead of leaving it to retry.
        if let Some(sd) = ctx.adopted.get(&item.from) {
            let why = format!("{REASON_STOOD_DOWN}: {} sends for {} now", sd.by, item.from);
            let _ = ctx.mailbox.record_last_error(&item.id, why);
            match ctx.mailbox.mark(&item.id, DeliveryStatus::Failed, None) {
                Ok(_) => report.failed += 1,
                Err(err) => eprintln!("p5: outbox {}: not failed: {err}", item.id),
            }
            continue;
        }
        // One bad row must not stall the rest: an error counts as an attempt
        // (so its backoff grows and it reaches the cap) and we move on.
        let status = match deliver_item(ctx, &item, &item.to, &item.from, &item.body, false) {
            Ok(resp) => resp.status,
            Err(err) => {
                eprintln!("p5: outbox retry {}: {err}", item.id);
                let _ = ctx.mailbox.record_last_error(&item.id, err.to_string());
                None
            }
        };
        match status.as_deref() {
            Some("delivered") | Some("acked") => report.delivered += 1,
            Some("failed") => report.failed += 1,
            Some("held") => report.held += 1,
            _ => match ctx.mailbox.record_attempt(&item.id, now) {
                Ok(after) if after.status == DeliveryStatus::Failed => report.failed += 1,
                Ok(_) => report.queued += 1,
                Err(err) => {
                    eprintln!("p5: outbox retry {}: attempt not recorded: {err}", item.id);
                    report.queued += 1;
                }
            },
        }
    }
    Ok(report)
}

/// Deliver a row that is already durable in sent/outbox: remote (live, or
/// hold), or a local handle on this box.
fn deliver_item(
    ctx: &SmContext,
    item: &MailItem,
    to: &PostalAddr,
    from: &PostalAddr,
    body: &str,
    no_wake: bool,
) -> Result<MsgResponse, SmError> {
    let to = to.clone();
    let from = from.clone();
    if !ctx.dest_is_local(&to) {
        if ctx.hold {
            return crate::hold::finish_remote(ctx, item, &to, &from, body);
        }
        return send_live(ctx, item, &from, body, no_wake, &to);
    }

    let typ = declared_typ(ctx, &to);
    if typ != Some(PeerType::Session) && typ != Some(PeerType::Turn) {
        // Unknown is not session (K22).
        return Ok(MsgResponse::ok_status(
            item.id.clone(),
            &to,
            DeliveryStatus::Queued,
            item.attempts,
            None,
            false,
        ));
    }

    let inbound = Inbound {
        id: item.id.clone(),
        to: to.clone(),
        from,
        body: body.to_string(),
        mode: DeliveryMode::Live,
        typ: typ.expect("session or turn"),
        files: Vec::new(),
        no_wake,
    };

    match receive_msg(ctx, &inbound) {
        Ok(rx) => {
            let marked = ctx
                .mailbox
                .mark(&item.id, DeliveryStatus::Delivered, None)?;
            Ok(MsgResponse::ok_status(
                marked.id,
                &to,
                DeliveryStatus::Delivered,
                marked.attempts,
                rx.target_session_id,
                rx.already,
            ))
        }
        Err(ReceiveError::Permanent { reason, .. }) if is_retryable_receive(reason) => {
            // 503 host_down → later HOLD; 429 → retry live. Stay queued.
            Ok(MsgResponse::ok_status(
                item.id.clone(),
                &to,
                DeliveryStatus::Queued,
                item.attempts,
                None,
                false,
            ))
        }
        Err(ReceiveError::Permanent { reason, hint }) => {
            let marked = ctx.mailbox.mark(&item.id, DeliveryStatus::Failed, None)?;
            let mut resp = MsgResponse::fail(
                Some(marked.id),
                Some(&to),
                Some(DeliveryStatus::Failed),
                reason,
                hint,
            );
            resp.attempts = marked.attempts;
            Ok(resp)
        }
        Err(ReceiveError::Mailbox(MailboxError::Gated)) => {
            let marked = ctx.mailbox.mark(&item.id, DeliveryStatus::Failed, None)?;
            Ok(MsgResponse::fail(
                Some(marked.id),
                Some(&to),
                Some(DeliveryStatus::Failed),
                REASON_GATED,
                "tools.files=off",
            ))
        }
        Err(ReceiveError::Mailbox(err)) => Err(err.into()),
    }
}

/// Remote dest: pairing-key proof then POST. Without a local identity, do not dial.
fn send_live(
    ctx: &SmContext,
    item: &MailItem,
    from: &PostalAddr,
    body: &str,
    no_wake: bool,
    to: &PostalAddr,
) -> Result<MsgResponse, SmError> {
    let Some(key) = load_identity(ctx.mailbox.root()) else {
        return Ok(MsgResponse::ok_status(
            item.id.clone(),
            to,
            DeliveryStatus::Queued,
            item.attempts,
            None,
            false,
        ));
    };
    let base = ctx.live_base.clone().unwrap_or_else(|| to.live_base_url());
    let result = ctx.live.send(
        &key,
        &LiveRequest {
            base_url: base,
            to: to.to_string(),
            from: from.to_string(),
            id: item.id.clone(),
            wake: !no_wake,
            mode: item.mode.as_str().to_string(),
            body: body.to_string(),
        },
    );
    match result {
        LiveResult::Delivered { already } => {
            let marked = ctx
                .mailbox
                .mark(&item.id, DeliveryStatus::Delivered, None)?;
            Ok(MsgResponse::ok_status(
                marked.id,
                to,
                DeliveryStatus::Delivered,
                marked.attempts,
                None,
                already,
            ))
        }
        LiveResult::Queued { last_error, .. } => {
            let marked = ctx.mailbox.record_last_error(&item.id, &last_error)?;
            let mut resp = MsgResponse::ok_status(
                marked.id,
                to,
                DeliveryStatus::Queued,
                marked.attempts,
                None,
                false,
            );
            resp.hint = Some(friend_keep_hint(ctx, to, &last_error));
            Ok(resp)
        }
        LiveResult::Permanent { reason, hint } => {
            let marked = ctx.mailbox.mark(&item.id, DeliveryStatus::Failed, None)?;
            let mut resp = MsgResponse::fail(
                Some(marked.id),
                Some(to),
                Some(DeliveryStatus::Failed),
                reason,
                hint,
            );
            resp.attempts = marked.attempts;
            Ok(resp)
        }
    }
}

fn friend_keep_hint(ctx: &SmContext, to: &PostalAddr, last_error: &str) -> String {
    if ctx
        .roster
        .get(to)
        .is_some_and(|e| e.trust == Trust::Trusted)
    {
        return format!(
            "{to} is a friend but isn't reachable yet ({last_error}). Message kept. They just need Postal running (install + p5 login); you don't redo the invite."
        );
    }
    last_error.to_string()
}

fn load_identity(root: &std::path::Path) -> Option<KeyPair> {
    KeyPair::load(root).ok().flatten()
}

/// Inbound payload for the session receiver (local path; later `POST /p5/msg`).
#[derive(Debug, Clone)]
pub struct Inbound {
    pub id: String,
    pub to: PostalAddr,
    pub from: PostalAddr,
    pub body: String,
    pub mode: DeliveryMode,
    pub typ: PeerType,
    pub files: Vec<PathBuf>,
    pub no_wake: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveOutcome {
    pub already: bool,
    pub target_session_id: Option<String>,
}

#[derive(Debug)]
pub enum ReceiveError {
    Permanent { reason: &'static str, hint: String },
    Mailbox(MailboxError),
}

impl From<MailboxError> for ReceiveError {
    fn from(err: MailboxError) -> Self {
        Self::Mailbox(err)
    }
}

/// Inbound entry for the resident agent. Branch on **our** type (K22).
pub fn receive_msg(ctx: &SmContext, inbound: &Inbound) -> Result<ReceiveOutcome, ReceiveError> {
    // S7: the adopter receives for this handle (it pulls from hold), so the
    // sender should hold, not retry us.
    if ctx.adopted.is_stood_down(&inbound.to) {
        return Err(permanent(
            REASON_HOST_DOWN,
            "this handle is adopted by another host; hold it",
        ));
    }
    if inbound_is_turn(ctx, inbound) {
        receive_turn(ctx, inbound)
    } else {
        receive_session(ctx, inbound)
    }
}

fn inbound_is_turn(ctx: &SmContext, inbound: &Inbound) -> bool {
    ctx.our_typ == Some(PeerType::Turn) || declared_typ(ctx, &inbound.to) == Some(PeerType::Turn)
}

pub fn is_retryable_receive(reason: &str) -> bool {
    reason == REASON_HOST_DOWN || reason == REASON_RATE_LIMITED
}

/// Session receiver SM. Attach leftover + real wake/spawn are not in this PR.
pub fn receive_session(ctx: &SmContext, inbound: &Inbound) -> Result<ReceiveOutcome, ReceiveError> {
    if !pairing_allowed(ctx, inbound) {
        return Err(permanent(
            REASON_NOT_CONNECTED,
            "send direction is not trusted",
        ));
    }

    // Auth → dedup id (K20) → gates. A retry of an already-fsynced id is
    // `{already: true}` even if --no-wake / files-off would refuse a first write.
    if inbox_has_id(ctx, &inbound.id)? {
        return Ok(ReceiveOutcome {
            already: true,
            target_session_id: session_id_hint(ctx, &inbound.to),
        });
    }

    let Some(home) = ctx.homes.get(&inbound.to) else {
        return Err(permanent(
            REASON_NO_AGENT,
            "no homes row for this address; p5 does not invent a bot",
        ));
    };

    if home.harness.is_none() && home.launch.is_empty() {
        return Err(permanent(
            REASON_NO_AGENT,
            "homes row has no harness; p5 does not invent a bot",
        ));
    }

    let live = ctx.live_session(&inbound.to);
    if live.is_none() {
        if inbound.no_wake {
            return Err(permanent(
                REASON_DORMANT_NO_WAKE,
                "session is dormant; omit --no-wake to write inbox",
            ));
        }
        if !home.tools.wake {
            return Err(permanent(REASON_GATED, "tools.wake=off"));
        }
    }

    if !inbound.files.is_empty() && !home.tools.files {
        return Err(permanent(REASON_GATED, "tools.files=off"));
    }

    ctx.mailbox.receive(ReceiveRequest {
        id: inbound.id.clone(),
        to: inbound.to.clone(),
        from: inbound.from.clone(),
        body: inbound.body.clone(),
        mode: inbound.mode,
        typ: inbound.typ,
        files: inbound.files.clone(),
        files_allowed: home.tools.files,
        title: None,
        hold_id: None,
    })?;

    if let Err(err) = last_mile::after_inbox_fsync(ctx, home, inbound) {
        // The mail is safe in the inbox; only the nudge failed. Retry it.
        eprintln!("p5: last-mile: {err} (will retry)");
        crate::retry::queue_knock(
            ctx.mailbox.root(),
            &inbound.id,
            inbound.no_wake,
            &err.to_string(),
            std::time::SystemTime::now(),
        );
    }

    Ok(ReceiveOutcome {
        already: false,
        target_session_id: live
            .map(|s| s.session_id.clone())
            .or_else(|| home.session_id.clone()),
    })
}

/// Turn receiver SM. HOST UP = gateway `/health`. Then inbox, then sendPrompt.
///
/// No session map, no WAIT_READY, no PTY spawn. SendToAgent is not a public
/// HTTP verb — we only POST `/api/sendPrompt` on loopback. Health fail writes
/// nothing; a durable inbox id is required before sendPrompt so a persist
/// miss cannot double-bill.
pub fn receive_turn(ctx: &SmContext, inbound: &Inbound) -> Result<ReceiveOutcome, ReceiveError> {
    if !pairing_allowed(ctx, inbound) {
        return Err(permanent(
            REASON_NOT_CONNECTED,
            "send direction is not trusted",
        ));
    }

    if inbox_has_id(ctx, &inbound.id)? {
        return Ok(ReceiveOutcome {
            already: true,
            target_session_id: None,
        });
    }

    let Some(home) = ctx.homes.get(&inbound.to) else {
        return Err(permanent(
            REASON_NO_AGENT,
            "no homes row for this address; p5 does not invent a bot",
        ));
    };

    if !inbound.files.is_empty() && !home.tools.files {
        return Err(permanent(REASON_GATED, "tools.files=off"));
    }

    let files_allowed = home.tools.files;

    if turn::health_up(&ctx.turn).is_err() {
        return Err(permanent(
            REASON_HOST_DOWN,
            "turn gateway /health is down; sender should HOLD",
        ));
    }

    let reserved_at = Instant::now();
    {
        let mut lim = ctx.turn_limiter.lock().unwrap_or_else(|e| e.into_inner());
        if !lim.try_reserve(&inbound.from, reserved_at) {
            return Err(permanent(
                REASON_RATE_LIMITED,
                "12 turns / hour / sending peer",
            ));
        }
    }

    if let Err(err) = ctx.mailbox.receive(ReceiveRequest {
        id: inbound.id.clone(),
        to: inbound.to.clone(),
        from: inbound.from.clone(),
        body: inbound.body.clone(),
        mode: inbound.mode,
        typ: PeerType::Turn,
        files: inbound.files.clone(),
        files_allowed,
        title: None,
        hold_id: None,
    }) {
        release_turn_slot(ctx, &inbound.from, reserved_at);
        return Err(err.into());
    }

    if let Err(err) = last_mile::after_inbox_fsync(ctx, home, inbound) {
        // Inbox is durable, so this is delivered. Telling the sender to HOLD
        // here meant its retry hit `already` and the bot was never prompted.
        // Retry the prompt ourselves instead.
        eprintln!("p5: turn last-mile: {err} (will retry)");
        crate::retry::queue_knock(
            ctx.mailbox.root(),
            &inbound.id,
            inbound.no_wake,
            &err.to_string(),
            std::time::SystemTime::now(),
        );
    }

    Ok(ReceiveOutcome {
        already: false,
        target_session_id: None,
    })
}

fn release_turn_slot(ctx: &SmContext, from: &PostalAddr, at: Instant) {
    ctx.turn_limiter
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .release(from, at);
}

fn pairing_allowed(ctx: &SmContext, inbound: &Inbound) -> bool {
    // Local dest or loopback secret. Public inbound checks proof in http.rs.
    if ctx.dest_is_local(&inbound.to) || ctx.dev_secret {
        return true;
    }
    ctx.roster
        .get(&inbound.from)
        .is_some_and(|entry| entry.trust == Trust::Trusted)
}

/// Peer-declared type (K22). Roster wins for *peers*. A local HomeRow uses
/// **our** advertised type (`P5_TYP` / config), defaulting to Session.
/// `None` is unknown — do not guess.
pub fn declared_typ(ctx: &SmContext, to: &PostalAddr) -> Option<PeerType> {
    if let Some(entry) = ctx.roster.get(to) {
        return Some(entry.typ);
    }
    if ctx.homes.get(to).is_some() {
        return Some(ctx.our_typ.unwrap_or(PeerType::Session));
    }
    None
}

fn inbox_has_id(ctx: &SmContext, id: &str) -> Result<bool, ReceiveError> {
    match ctx.mailbox.read_inbox(id) {
        Ok(_) => Ok(true),
        Err(MailboxError::NotFound { .. }) => Ok(false),
        // InvalidId is a reject, not a miss — otherwise we sendPrompt then fail persist.
        Err(err) => Err(ReceiveError::Mailbox(err)),
    }
}

fn session_id_hint(ctx: &SmContext, to: &PostalAddr) -> Option<String> {
    ctx.live_session(to)
        .map(|s| s.session_id)
        .or_else(|| ctx.homes.get(to).and_then(|h| h.session_id.clone()))
}

pub(crate) fn caller_session_ids() -> Vec<String> {
    let mut out = Vec::new();
    for name in ["K2_SESSION_ID", "GROK_SESSION_ID", "CLAUDE_SESSION_ID"] {
        if let Ok(raw) = std::env::var(name) {
            let s = raw.trim();
            if !s.is_empty() {
                out.push(s.to_string());
            }
        }
    }
    out
}

fn same_cwd(a: &Path, b: &Path) -> bool {
    let ca = a.canonicalize().unwrap_or_else(|_| a.to_path_buf());
    let cb = b.canonicalize().unwrap_or_else(|_| b.to_path_buf());
    ca == cb
}

/// Grok Bot / turn rows share a cwd (`/workspace`). From is session id only.
fn grok_style_home(row: &HomeRow) -> bool {
    let h = row.harness.as_deref().unwrap_or("").trim();
    let t = row.terminal.as_deref().unwrap_or("").trim();
    h.eq_ignore_ascii_case("grok")
        || h.eq_ignore_ascii_case("turn")
        || t.eq_ignore_ascii_case("grok")
        || t.eq_ignore_ascii_case("turn")
}

/// From is the homes row for *this* process. Never a CLI flag (impersonation).
pub(crate) fn resolve_from_homes(homes: &Homes) -> Result<PostalAddr, SmError> {
    resolve_from_homes_at(homes, &caller_session_ids(), std::env::current_dir().ok().as_deref())
}

fn resolve_from_homes_at(
    homes: &Homes,
    ids: &[String],
    cwd: Option<&Path>,
) -> Result<PostalAddr, SmError> {
    pick_from(homes, ids, cwd).ok_or_else(|| SmError::NoIdentity(from_identity_report(homes, ids, cwd)))
}

fn pick_from(homes: &Homes, ids: &[String], cwd: Option<&Path>) -> Option<PostalAddr> {
    let mut by_sid: Vec<PostalAddr> = homes
        .iter()
        .filter(|(_, row)| {
            row.session_id
                .as_deref()
                .is_some_and(|sid| ids.iter().any(|id| id == sid))
        })
        .map(|(addr, _)| addr.clone())
        .collect();
    by_sid.sort();
    by_sid.dedup();
    if by_sid.len() == 1 {
        return Some(by_sid.remove(0));
    }
    if by_sid.len() > 1 {
        return None;
    }
    // Grok Bot turns share /workspace. Cwd is not From for harness=grok.
    if let Some(cwd) = cwd {
        let mut by_cwd: Vec<PostalAddr> = homes
            .iter()
            .filter(|(_, row)| !grok_style_home(row) && same_cwd(&row.cwd, cwd))
            .map(|(addr, _)| addr.clone())
            .collect();
        by_cwd.sort();
        by_cwd.dedup();
        if by_cwd.len() == 1 {
            return Some(by_cwd.remove(0));
        }
        if by_cwd.len() > 1 {
            return None;
        }
    }
    if homes.len() == 1 {
        let (addr, row) = homes.iter().next().unwrap();
        if grok_style_home(row) {
            return None;
        }
        return Some(addr.clone());
    }
    None
}

/// Diagnose From the way `p5 whoami` / `no_identity` should. Not a spoofable --from.
pub(crate) fn from_identity_report(
    homes: &Homes,
    ids: &[String],
    cwd: Option<&Path>,
) -> String {
    let mut lines = Vec::new();
    match pick_from(homes, ids, cwd) {
        Some(addr) => lines.push(format!("From: {addr}")),
        None => lines.push("From: unresolved".into()),
    }
    for name in ["GROK_SESSION_ID", "K2_SESSION_ID", "CLAUDE_SESSION_ID"] {
        match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => lines.push(format!("{name}: {}", v.trim())),
            _ => lines.push(format!("{name}: unset")),
        }
    }
    match cwd {
        Some(p) => lines.push(format!("cwd: {}", p.display())),
        None => lines.push("cwd: unset".into()),
    }
    if let Some(cwd) = cwd {
        let mut hits: Vec<String> = homes
            .iter()
            .filter(|(_, row)| same_cwd(&row.cwd, cwd))
            .map(|(addr, _)| addr.handle().to_string())
            .collect();
        hits.sort();
        hits.dedup();
        if hits.is_empty() {
            lines.push("cwd matches: (none)".into());
        } else {
            lines.push(format!("cwd matches: {}", hits.join(" ")));
        }
    }
    for (addr, row) in homes.iter() {
        if grok_style_home(row)
            && row
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
        {
            lines.push(format!("{addr} session empty — cannot be From"));
        }
    }
    let grok_empty = homes.iter().any(|(addr, row)| {
        grok_style_home(row)
            && addr.handle().eq_ignore_ascii_case("grok")
            && row
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
    });
    if grok_empty {
        lines.push(
            "next: export GROK_SESSION_ID=<Sand UUID> && p5 handle claim grok --plugin grok --session \"$GROK_SESSION_ID\" --force"
                .into(),
        );
        lines.push("note: Sand does not export GROK_SESSION_ID — export-alone is not enough if grok:: session is empty".into());
    } else if std::env::var("GROK_SESSION_ID")
        .ok()
        .map(|s| s.trim().is_empty())
        .unwrap_or(true)
        && homes.iter().any(|(_, row)| grok_style_home(row))
    {
        lines.push("note: Sand does not export GROK_SESSION_ID".into());
    }
    lines.join("\n")
}

fn resolve_from(ctx: &SmContext, req: &MsgRequest) -> Result<PostalAddr, SmError> {
    let ids = if req.session_ids.is_empty() {
        caller_session_ids()
    } else {
        req.session_ids.clone()
    };
    let cwd;
    let cwd_ref = if let Some(p) = req.cwd.as_deref() {
        Some(p)
    } else {
        cwd = std::env::current_dir().ok();
        cwd.as_deref()
    };
    resolve_from_homes_at(&ctx.homes, &ids, cwd_ref)
}

fn permanent(reason: &'static str, hint: impl Into<String>) -> ReceiveError {
    ReceiveError::Permanent {
        reason,
        hint: hint.into(),
    }
}

/// `NAME=0` / `false` / `off` / `no` turns a default-on feature off.
pub(crate) fn env_flag_off(name: &str) -> bool {
    matches!(
        std::env::var(name).map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Ok("0" | "false" | "off" | "no")
    )
}

pub(crate) fn env_flag(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => {
            let v = v.trim();
            !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
        }
        Err(_) => false,
    }
}


fn load_our_typ(root: &Path) -> Option<PeerType> {
    if let Some(t) = parse_typ_env("P5_TYP") {
        return Some(t);
    }
    if let Ok(cfg) = p5_plane::PlaneConfig::load(root) {
        if let Some(raw) = cfg.typ.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(t) = raw.parse() {
                return Some(t);
            }
        }
    }
    parse_typ_config(&root.join("config.toml"))
}

fn parse_typ_env(name: &str) -> Option<PeerType> {
    env_nonempty(name).and_then(|s| s.parse().ok())
}

fn parse_typ_config(path: &Path) -> Option<PeerType> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // `type=` first so it is not eaten by `typ`.
        let rest = line
            .strip_prefix("type")
            .or_else(|| line.strip_prefix("typ"))?;
        let rest = rest.trim().strip_prefix('=')?.trim();
        let val = rest.trim_matches('"').trim_matches('\'').trim();
        if let Ok(t) = val.parse::<PeerType>() {
            return Some(t);
        }
    }
    None
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// True when `root` has no live-map file (the map is process-only).
#[cfg(test)]
fn session_map_not_on_disk(root: &std::path::Path) -> bool {
    !root.join("session_map").exists() && !root.join("session_map.json").exists()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    use p5_core::{HomeRow, RosterEntry, ToolFlags};

    use crate::session_map::LiveSession;

    fn addr(s: &str) -> PostalAddr {
        s.parse().unwrap()
    }

    fn home(address: &str, wake: bool, harness: bool) -> HomeRow {
        let address = addr(address);
        let host = address.host().to_string();
        HomeRow {
            address,
            session_id: Some("sess-1".into()),
            cwd: PathBuf::from("/srv/scout"),
            inbox_root: None,
            launch: if harness {
                vec!["claude".into()]
            } else {
                Vec::new()
            },
            harness: if harness { Some("claude".into()) } else { None },
            terminal: None,
            tools: ToolFlags {
                files: false,
                live_inject: true,
                wake,
            },
            enrolled_host: host,
        }
    }

    fn ctx_with_home(root: &Path, wake: bool) -> SmContext {
        let mut ctx = SmContext::new(root);
        ctx.homes
            .insert(home("scout::acme.postal.bot", wake, true))
            .unwrap();
        ctx
    }

    fn stand_down(ctx: &mut SmContext, a: &str) {
        ctx.adopted.handles.insert(
            a.into(),
            p5_core::StandDown { by: "k2".into(), since: 1, key_exported_at: None },
        );
    }

    #[test]
    fn a_stood_down_handle_is_not_local_and_never_received_for() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_with_home(tmp.path(), true);
        stand_down(&mut ctx, "scout::acme.postal.bot");
        let to = addr("scout::acme.postal.bot");
        assert!(!ctx.dest_is_local(&to));
        let inbound = Inbound {
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            to: to.clone(),
            from: addr("jarvis::other.postal.bot"),
            body: "hi".into(),
            mode: DeliveryMode::Live,
            typ: PeerType::Session,
            files: Vec::new(),
            no_wake: false,
        };
        match receive_msg(&ctx, &inbound) {
            Err(ReceiveError::Permanent { reason, .. }) => assert_eq!(reason, REASON_HOST_DOWN),
            other => panic!("expected host_down, got {other:?}"),
        }
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
    }

    #[test]
    fn flush_fails_mail_queued_before_a_stand_down_and_sends_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_with_home(tmp.path(), true);
        // Remote and no live target: the send stays queued in the outbox.
        ctx.live_base = Some("http://127.0.0.1:9".into());
        ctx.live_timeout = Duration::from_millis(200);
        let mut req = msg("jarvis::other.postal.bot", "before");
        req.session_ids = vec!["sess-1".into()];
        req.cwd = Some(PathBuf::from("/srv/scout"));
        let resp = send_msg(&ctx, &req).unwrap();
        let id = resp.id.clone().unwrap();
        assert_eq!(ctx.mailbox.list_outbox().unwrap().len(), 1, "{resp:?}");

        stand_down(&mut ctx, "scout::acme.postal.bot");
        // A live target that records any request: it must see none.
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        ctx.live_base = Some(format!("http://{}", listener.local_addr().unwrap()));
        listener.set_nonblocking(true).unwrap();
        let far = std::time::SystemTime::now() + Duration::from_secs(365 * 86400);
        let report = flush_outbox(&ctx, far).unwrap();
        if listener.accept().is_ok() {
            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!((report.tried, report.failed), (1, 1));
        assert!(ctx.mailbox.list_outbox().unwrap().is_empty());
        let row = ctx.mailbox.read_sent(&id).unwrap();
        assert_eq!(row.status, DeliveryStatus::Failed);
        assert!(row.last_error.unwrap().starts_with("stood_down"));
    }

    #[test]
    fn p5_refuses_to_send_from_a_stood_down_handle() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_with_home(tmp.path(), true);
        stand_down(&mut ctx, "scout::acme.postal.bot");
        let mut req = msg("jarvis::other.postal.bot", "hi");
        req.session_ids = vec!["sess-1".into()];
        req.cwd = Some(PathBuf::from("/srv/scout"));
        let resp = send_msg(&ctx, &req).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.reason.as_deref(), Some(REASON_STOOD_DOWN));
        assert_eq!(resp.exit_code(), EXIT_GATED);
        assert!(ctx.mailbox.list_outbox().unwrap().is_empty());
    }

    fn msg(to: &str, body: &str) -> MsgRequest {
        MsgRequest {
            to: to.into(),
            body: body.into(),
            no_wake: false,
            cwd: None,
            session_ids: Vec::new(),
        }
    }

    #[test]
    fn local_home_writes_inbox_and_marks_delivered() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_with_home(tmp.path(), true);
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "hello scout")).unwrap();
        assert!(resp.success);
        assert_eq!(resp.status.as_deref(), Some("delivered"));
        assert_eq!(resp.reason, None);
        let id = resp.id.as_deref().unwrap();
        assert_eq!(
            ctx.mailbox.read_sent(id).unwrap().status,
            DeliveryStatus::Delivered
        );
        assert!(ctx.mailbox.list_outbox().unwrap().is_empty());
        let inbox = ctx.mailbox.read_inbox(id).unwrap();
        assert_eq!(inbox.body, "hello scout");
        assert_eq!(inbox.from, addr("scout::acme.postal.bot"));
        assert!(session_map_not_on_disk(tmp.path()));
    }

    fn spawn_usage(status: u16, body: &str) -> String {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = body.to_string();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ready_tx.send(());
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        ready_rx.recv().unwrap();
        format!("http://{addr}")
    }

    #[test]
    fn send_gates_from_plane_not_local_ledger() {
        let tmp = tempfile::tempdir().unwrap();
        let url = spawn_usage(
            200,
            r#"{"host":"acme.postal.bot","period":"2026-08","sent":100,"limit":100,"remaining":0,"plan":"free","subdomains":1,"subdomain_included":1}"#,
        );
        let mut ctx = ctx_with_home(tmp.path(), true);
        ctx.billing = true;
        ctx.plane_url = url;
        ctx.plane_token = Some("k2c_test".into());
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "hello scout")).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.reason.as_deref(), Some(REASON_QUOTA));
    }

    #[test]
    fn send_fails_closed_on_usage_parse_miss() {
        let tmp = tempfile::tempdir().unwrap();
        let url = spawn_usage(200, r#"{"subdomains":{"n":1}}"#);
        let mut ctx = ctx_with_home(tmp.path(), true);
        ctx.billing = true;
        ctx.plane_url = url;
        ctx.plane_token = Some("k2c_test".into());
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "hello scout")).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.reason.as_deref(), Some(REASON_ERROR));
        assert_ne!(resp.reason.as_deref(), Some(REASON_QUOTA));
        assert!(resp.hint.as_deref().is_some_and(|h| !h.is_empty()));
    }

    #[test]
    fn remote_stays_queued() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = SmContext::new(tmp.path());
        ctx.homes
            .insert(home("alice::acme.postal.bot", true, true))
            .unwrap();
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "hold please")).unwrap();
        assert!(resp.success);
        assert_eq!(resp.status.as_deref(), Some("queued"));
        assert_eq!(resp.exit_code(), EXIT_OK);
        let id = resp.id.as_deref().unwrap();
        assert_eq!(
            ctx.mailbox.read_sent(id).unwrap().status,
            DeliveryStatus::Queued
        );
        assert_eq!(ctx.mailbox.list_outbox().unwrap().len(), 1);
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
        assert!(ctx.mailbox.read_sent(id).unwrap().last_error.is_none());
    }

    #[test]
    fn remote_without_identity_does_not_dial() {
        let tmp = tempfile::tempdir().unwrap();
        let peer =
            p5_live::mock::HttpsPeer::spawn(200, r#"{"already":false,"status":"delivered"}"#);
        let mut ctx = SmContext::new(tmp.path());
        ctx.live_base = Some(peer.base_url.clone());
        ctx.live =
            LiveClient::with_root_der(std::time::Duration::from_secs(2), &peer.cert_der).unwrap();
        let resp = send_msg(&ctx, &remote_peer_msg()).unwrap();
        assert_eq!(resp.reason.as_deref(), Some(REASON_NO_IDENTITY));
        assert!(!resp.success);
        assert!(peer.recorded().is_empty());
        assert!(resp.id.is_none());
    }

    fn remote_peer_msg() -> MsgRequest {
        msg("scout::peer.postal.bot", "hello scout")
    }

    fn live_ctx_https(root: &Path, peer: &p5_live::mock::HttpsPeer) -> SmContext {
        KeyPair::load_or_create(root).unwrap();
        let mut ctx = SmContext::new(root);
        ctx.homes
            .insert(home("alice::acme.postal.bot", true, true))
            .unwrap();
        ctx.live_base = Some(peer.base_url.clone());
        ctx.live =
            LiveClient::with_root_der(std::time::Duration::from_secs(2), &peer.cert_der).unwrap();
        ctx
    }

    #[test]
    fn live_https_2xx_marks_delivered_and_sends_proof() {
        let tmp = tempfile::tempdir().unwrap();
        let peer = p5_live::mock::HttpsPeer::spawn(
            200,
            r#"{"already":false,"status":"delivered","typ":"session"}"#,
        );
        let ctx = live_ctx_https(tmp.path(), &peer);
        let resp = send_msg(&ctx, &remote_peer_msg()).unwrap();
        assert!(resp.success);
        assert_eq!(resp.status.as_deref(), Some("delivered"));
        let id = resp.id.as_deref().unwrap();
        let sent = ctx.mailbox.read_sent(id).unwrap();
        assert_eq!(sent.status, DeliveryStatus::Delivered);
        assert!(sent.last_error.is_none());
        assert!(ctx.mailbox.list_outbox().unwrap().is_empty());
        let rec = peer.recorded();
        assert_eq!(rec.len(), 1);
        let proof = rec[0].header(p5_live::PROOF_HEADER).expect("proof header");
        assert_eq!(proof.len(), 128);
        assert_eq!(rec[0].header(p5_live::IDEMPOTENCY_HEADER), Some(id));
    }

    #[test]
    fn live_timeout_stays_queued() {
        let tmp = tempfile::tempdir().unwrap();
        KeyPair::load_or_create(tmp.path()).unwrap();
        let mut ctx = SmContext::new(tmp.path());
        ctx.homes
            .insert(home("alice::acme.postal.bot", true, true))
            .unwrap();
        ctx.live_base = Some(p5_live::spawn_hang());
        ctx.live = LiveClient::with_timeout(std::time::Duration::from_millis(250));
        let resp = send_msg(&ctx, &remote_peer_msg()).unwrap();
        assert!(resp.success);
        assert_eq!(resp.status.as_deref(), Some("queued"));
        let id = resp.id.as_deref().unwrap();
        let sent = ctx.mailbox.read_sent(id).unwrap();
        assert_eq!(sent.status, DeliveryStatus::Queued);
        assert!(sent.hold_id.is_none());
        assert!(
            sent.last_error.as_deref() == Some("timeout")
                || sent.last_error.as_deref() == Some("no_status"),
            "{:?}",
            sent.last_error
        );
        assert_eq!(ctx.mailbox.list_outbox().unwrap().len(), 1);
    }

    #[test]
    fn live_401_unauthorized_stays_queued() {
        let tmp = tempfile::tempdir().unwrap();
        let peer = p5_live::mock::HttpsPeer::spawn(401, r#"{"error":"unauthorized"}"#);
        let ctx = live_ctx_https(tmp.path(), &peer);
        let resp = send_msg(&ctx, &remote_peer_msg()).unwrap();
        assert!(resp.success);
        assert_eq!(resp.status.as_deref(), Some("queued"));
        let id = resp.id.as_deref().unwrap();
        let sent = ctx.mailbox.read_sent(id).unwrap();
        assert_eq!(sent.status, DeliveryStatus::Queued);
        assert_eq!(sent.last_error.as_deref(), Some("401"));
        assert!(sent.hold_id.is_none());
    }

    #[test]
    fn live_401_not_connected_is_failed() {
        let tmp = tempfile::tempdir().unwrap();
        let peer = p5_live::mock::HttpsPeer::spawn(
            401,
            r#"{"error":"not_connected","reason":"not_connected"}"#,
        );
        let ctx = live_ctx_https(tmp.path(), &peer);
        let resp = send_msg(&ctx, &remote_peer_msg()).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.reason.as_deref(), Some(REASON_NOT_CONNECTED));
        assert_eq!(resp.status.as_deref(), Some("failed"));
        let id = resp.id.as_deref().unwrap();
        assert_eq!(
            ctx.mailbox.read_sent(id).unwrap().status,
            DeliveryStatus::Failed
        );
    }

    #[test]
    fn live_503_queued_not_held() {
        let tmp = tempfile::tempdir().unwrap();
        let peer = p5_live::mock::HttpsPeer::spawn(503, r#"{"error":"host_down"}"#);
        let ctx = live_ctx_https(tmp.path(), &peer);
        let resp = send_msg(&ctx, &remote_peer_msg()).unwrap();
        assert!(resp.success);
        assert_eq!(resp.status.as_deref(), Some("queued"));
        let id = resp.id.as_deref().unwrap();
        let sent = ctx.mailbox.read_sent(id).unwrap();
        assert_eq!(sent.status, DeliveryStatus::Queued);
        assert_eq!(sent.last_error.as_deref(), Some("host_down"));
        assert!(sent.hold_id.is_none());
        assert_eq!(ctx.mailbox.list_outbox().unwrap().len(), 1);
    }

    #[test]
    fn flush_outbox_retries_queued_and_delivers() {
        let tmp = tempfile::tempdir().unwrap();
        let down = p5_live::mock::HttpsPeer::spawn(503, r#"{"error":"host_down"}"#);
        let mut ctx = live_ctx_https(tmp.path(), &down);
        let resp = send_msg(&ctx, &remote_peer_msg()).unwrap();
        assert_eq!(resp.status.as_deref(), Some("queued"));
        let id = resp.id.unwrap();

        // Still down: one attempt counted, backoff set, still queued.
        let now = std::time::SystemTime::now();
        let r = flush_outbox(&ctx, now).unwrap();
        assert_eq!((r.tried, r.queued), (1, 1));
        let sent = ctx.mailbox.read_sent(&id).unwrap();
        assert_eq!(sent.attempts, 1);
        assert!(sent.next_attempt_at.is_some_and(|t| t > now));
        // Not due yet: nothing tried.
        assert_eq!(flush_outbox(&ctx, now).unwrap().tried, 0);

        // Peer back up: the next due flush delivers and the outbox empties.
        let up = p5_live::mock::HttpsPeer::spawn(
            200,
            r#"{"already":false,"status":"delivered","typ":"session"}"#,
        );
        ctx.live_base = Some(up.base_url.clone());
        ctx.live =
            LiveClient::with_root_der(std::time::Duration::from_secs(2), &up.cert_der).unwrap();
        let later = now + std::time::Duration::from_secs(3600);
        let r = flush_outbox(&ctx, later).unwrap();
        assert_eq!((r.tried, r.delivered), (1, 1));
        assert_eq!(ctx.mailbox.read_sent(&id).unwrap().status, DeliveryStatus::Delivered);
        assert!(ctx.mailbox.list_outbox().unwrap().is_empty());
    }

    #[test]
    fn flush_outbox_one_bad_row_does_not_stall_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_with_home(tmp.path(), true);
        let queue = |body: &str| {
            ctx.mailbox
                .enqueue(SendRequest {
                    to: addr("scout::acme.postal.bot"),
                    from: addr("scout::acme.postal.bot"),
                    body: body.into(),
                    mode: DeliveryMode::Live,
                    typ: PeerType::Session,
                    files: Vec::new(),
                    files_allowed: false,
                    title: None,
                })
                .unwrap()
        };
        let good = queue("good");
        std::thread::sleep(std::time::Duration::from_millis(5));
        let bad = queue("bad");
        // A directory where the bad row's inbox cover goes: every receive of
        // it fails with a mailbox error.
        std::fs::create_dir_all(tmp.path().join(format!("inbox/scout/{}.md", bad.id))).unwrap();

        let mut t = std::time::SystemTime::now();
        let r = flush_outbox(&ctx, t).unwrap();
        assert_eq!((r.tried, r.delivered, r.queued), (2, 1, 1), "{r:?}");
        assert_eq!(ctx.mailbox.read_sent(&good.id).unwrap().status, DeliveryStatus::Delivered);
        let row = ctx.mailbox.read_sent(&bad.id).unwrap();
        assert_eq!(row.attempts, 1);
        assert!(row.last_error.is_some());
        // Its backoff grows, and it reaches the cap like any other row.
        for _ in 1..p5_core::MAX_AUTO_ATTEMPTS {
            t += std::time::Duration::from_secs(3600);
            flush_outbox(&ctx, t).unwrap();
        }
        assert_eq!(ctx.mailbox.read_sent(&bad.id).unwrap().status, DeliveryStatus::Failed);
        assert!(ctx.mailbox.list_outbox().unwrap().is_empty());
    }

    #[test]
    fn flush_outbox_gives_up_after_max_attempts() {
        let tmp = tempfile::tempdir().unwrap();
        let down = p5_live::mock::HttpsPeer::spawn(503, r#"{"error":"host_down"}"#);
        let ctx = live_ctx_https(tmp.path(), &down);
        let id = send_msg(&ctx, &remote_peer_msg()).unwrap().id.unwrap();
        let mut t = std::time::SystemTime::now();
        for _ in 0..p5_core::MAX_AUTO_ATTEMPTS {
            t += std::time::Duration::from_secs(3600);
            flush_outbox(&ctx, t).unwrap();
        }
        assert_eq!(ctx.mailbox.read_sent(&id).unwrap().status, DeliveryStatus::Failed);
        assert!(ctx.mailbox.list_outbox().unwrap().is_empty());
    }

    fn roster_entry(typ: PeerType) -> RosterEntry {
        RosterEntry {
            typ,
            fingerprint: "fp".into(),
            public_key_pem: "pem".into(),
            trust: Trust::Trusted,
            pair_id: "p1".into(),
            sand_uuid: None,
            tools: ToolFlags::default(),
            pending_key: None,
        }
    }

    #[test]
    fn local_recv_without_declared_typ_stays_queued() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = SmContext::new(tmp.path());
        ctx.local_recv = true;
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "anyone home")).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.reason.as_deref(), Some(REASON_NO_IDENTITY));
        assert!(resp.id.is_none());
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
    }

    #[test]
    fn local_recv_declared_session_without_home_is_no_agent() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = SmContext::new(tmp.path());
        ctx.homes
            .insert(home("alice::acme.postal.bot", true, true))
            .unwrap();
        ctx.local_recv = true;
        ctx.roster.insert(
            addr("scout::acme.postal.bot"),
            roster_entry(PeerType::Session),
        );
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "anyone home")).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.reason.as_deref(), Some(REASON_NO_AGENT));
        assert_eq!(resp.status.as_deref(), Some("failed"));
        assert_eq!(resp.exit_code(), EXIT_ERROR);
        let id = resp.id.as_deref().unwrap();
        assert_eq!(
            ctx.mailbox.read_sent(id).unwrap().status,
            DeliveryStatus::Failed
        );
        assert!(ctx.mailbox.list_outbox().unwrap().is_empty());
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
    }

    #[test]
    fn no_harness_is_no_agent() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = SmContext::new(tmp.path());
        ctx.homes
            .insert(home("scout::acme.postal.bot", true, false))
            .unwrap();
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "ghost")).unwrap();
        assert_eq!(resp.reason.as_deref(), Some(REASON_NO_AGENT));
        assert!(!resp.success);
    }

    #[test]
    fn no_wake_without_live_is_dormant() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_with_home(tmp.path(), true);
        let mut req = msg("scout::acme.postal.bot", "shh");
        req.no_wake = true;
        let resp = send_msg(&ctx, &req).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.reason.as_deref(), Some(REASON_DORMANT_NO_WAKE));
        assert_eq!(resp.exit_code(), EXIT_ERROR);
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
        let id = resp.id.as_deref().unwrap();
        assert_eq!(
            ctx.mailbox.read_sent(id).unwrap().status,
            DeliveryStatus::Failed
        );
    }

    #[test]
    fn live_session_delivers_even_with_no_wake() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_with_home(tmp.path(), true);
        ctx.sessions.lock().unwrap().insert(
            addr("scout::acme.postal.bot"),
            LiveSession {
                session_id: "live-9".into(),
                ready: true,
            },
        );
        let mut req = msg("scout::acme.postal.bot", "knock");
        req.no_wake = true;
        let resp = send_msg(&ctx, &req).unwrap();
        assert!(resp.success);
        assert_eq!(resp.status.as_deref(), Some("delivered"));
        assert_eq!(resp.target_session_id.as_deref(), Some("live-9"));
        assert_eq!(ctx.mailbox.list_inbox(None, None).unwrap().len(), 1);
    }

    #[test]
    fn wake_off_without_live_is_gated() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_with_home(tmp.path(), false);
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "wake me")).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.reason.as_deref(), Some(REASON_GATED));
        assert_eq!(resp.exit_code(), EXIT_GATED);
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
    }

    #[test]
    fn receive_files_off_is_gated() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_with_home(tmp.path(), true);
        let src = tmp.path().join("note.bin");
        fs::write(&src, b"abc").unwrap();
        let inbound = Inbound {
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            to: addr("scout::acme.postal.bot"),
            from: addr("alice::acme.postal.bot"),
            body: "with file".into(),
            mode: DeliveryMode::Tray,
            typ: PeerType::Session,
            files: vec![src],
            no_wake: false,
        };
        match receive_session(&ctx, &inbound) {
            Err(ReceiveError::Permanent { reason, .. }) => assert_eq!(reason, REASON_GATED),
            other => panic!("expected gated, got {other:?}"),
        }
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
    }

    #[test]
    fn bad_address_has_no_sent_row() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = SmContext::new(tmp.path());
        let resp = send_msg(&ctx, &msg("scout@acme.postal.bot", "nope")).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.reason.as_deref(), Some(REASON_BAD_ADDRESS));
        assert_eq!(resp.exit_code(), EXIT_USAGE);
        assert!(ctx.mailbox.list_sent().unwrap().is_empty());
    }

    #[test]
    fn too_large_has_no_sent_row() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_with_home(tmp.path(), true);
        let body = "x".repeat(MAX_BODY_BYTES as usize + 1);
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", &body)).unwrap();
        assert_eq!(resp.reason.as_deref(), Some(REASON_TOO_LARGE));
        assert_eq!(resp.exit_code(), EXIT_USAGE);
        assert!(ctx.mailbox.list_sent().unwrap().is_empty());
    }

    #[test]
    fn turn_peer_host_down_stays_queued() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_with_home(tmp.path(), true);
        ctx.roster
            .insert(addr("scout::acme.postal.bot"), roster_entry(PeerType::Turn));
        ctx.turn.health_url = "http://127.0.0.1:1/health".into();
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "turn later")).unwrap();
        assert!(resp.success);
        assert_eq!(resp.status.as_deref(), Some("queued"));
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
    }

    #[test]
    fn fabric_stamp_is_p5_not_k2g() {
        let text = fabric_stamp(&addr("alice::acme.postal.bot"), "ship it");
        assert_eq!(text, "[from alice::acme.postal.bot] ship it");
        assert!(!text.contains("k2g"));
        assert!(!text.contains("[p5]"));
    }

    #[test]
    fn config_toml_typ_turn_is_our_typ() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("config.toml"), "typ = \"turn\"\naddr = \"grok::acme.postal.bot\"\n")
            .unwrap();
        let ctx = SmContext::load(tmp.path()).unwrap();
        assert_eq!(ctx.our_typ, Some(PeerType::Turn));
    }

    fn k2_inbound(body: &str) -> Inbound {
        Inbound {
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            to: addr("scout::acme.postal.bot"),
            from: addr("alice::acme.postal.bot"),
            body: body.into(),
            mode: DeliveryMode::Live,
            typ: PeerType::Session,
            files: Vec::new(),
            no_wake: false,
        }
    }

    #[test]
    fn k2_harness_knocks_after_inbox_fsync() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_with_home(tmp.path(), true);
        let mut row = ctx
            .homes
            .get(&addr("scout::acme.postal.bot"))
            .unwrap()
            .clone();
        row.harness = Some("k2".into());
        ctx.homes.insert(row).unwrap();
        ctx.last_mile.k2 = crate::k2::K2MsgClient::capture();
        let inbound = k2_inbound("hello scout");
        let rx = receive_session(&ctx, &inbound).unwrap();
        assert!(!rx.already);
        assert_eq!(ctx.mailbox.list_inbox(None, None).unwrap().len(), 1);
        let knocks = ctx.last_mile.k2.recorded();
        assert_eq!(knocks.len(), 1);
        assert_eq!(knocks[0].workspace, "/srv/scout");
        assert_eq!(knocks[0].from, "alice::acme.postal.bot");
        assert!(knocks[0].wake);
        assert_eq!(knocks[0].text, "[postal alice::acme.postal.bot]\n> hello scout");
        assert_eq!(knocks[0].id, "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(knocks[0].body, "hello scout");
        assert!(!knocks[0].text.contains("p5 inbox"));
        assert!(!knocks[0].text.contains("[p5:"));
        assert_eq!(knocks[0].project, "/srv/scout");
    }

    #[test]
    fn k2_knock_is_full_body_not_clipped_title() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_with_home(tmp.path(), true);
        let mut row = ctx
            .homes
            .get(&addr("scout::acme.postal.bot"))
            .unwrap()
            .clone();
        row.harness = Some("k2".into());
        ctx.homes.insert(row).unwrap();
        ctx.last_mile.k2 = crate::k2::K2MsgClient::capture();
        let body = "got your return on Postal: 01M0EYWFQGX5ZWW241RK7DX1XP live/acked. Round trip proven (HTTPS + harness=k2 knock both ways). Keep bot.postal.frpc until we ship a tarball with cert reuse.";
        let inbound = k2_inbound(body);
        receive_session(&ctx, &inbound).unwrap();
        let knocks = ctx.last_mile.k2.recorded();
        assert_eq!(knocks[0].text, format!("[postal alice::acme.postal.bot]\n> {body}"));
        assert_eq!(knocks[0].id, inbound.id);
        assert_eq!(knocks[0].body, body);
        assert!(knocks[0].text.contains("Keep bot.postal.frpc"));
        assert!(!knocks[0].text.ends_with("Round trip pro"));
    }

    #[test]
    fn other_harness_does_not_call_k2() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_with_home(tmp.path(), true);
        ctx.last_mile.k2 = crate::k2::K2MsgClient::capture();
        receive_session(&ctx, &k2_inbound("hello")).unwrap();
        assert!(ctx.last_mile.k2.recorded().is_empty());
        assert_eq!(ctx.mailbox.list_inbox(None, None).unwrap().len(), 1);
    }

    #[test]
    fn live_inject_off_skips_k2_knock() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = SmContext::new(tmp.path());
        let mut row = home("scout::acme.postal.bot", true, true);
        row.harness = Some("k2".into());
        row.tools.live_inject = false;
        ctx.homes.insert(row).unwrap();
        ctx.last_mile.k2 = crate::k2::K2MsgClient::capture();
        receive_session(&ctx, &k2_inbound("hello")).unwrap();
        assert!(ctx.last_mile.k2.recorded().is_empty());
        assert_eq!(ctx.mailbox.list_inbox(None, None).unwrap().len(), 1);
    }

    #[test]
    fn json_schema_has_prd_fields() {
        let resp = MsgResponse::ok_status(
            "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            &addr("scout::acme.postal.bot"),
            DeliveryStatus::Delivered,
            0,
            None,
            false,
        );
        let v: serde_json::Value = serde_json::from_str(&resp.to_json()).unwrap();
        for key in [
            "success",
            "id",
            "to",
            "status",
            "target_session_id",
            "attempts",
            "reason",
            "hint",
            "woke",
            "wake_ms",
            "already",
        ] {
            assert!(v.get(key).is_some(), "missing {key}");
        }
        assert_eq!(v["success"], true);
        assert_eq!(v["status"], "delivered");
    }

    #[test]
    fn receive_dedupes_id() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_with_home(tmp.path(), true);
        let inbound = Inbound {
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            to: addr("scout::acme.postal.bot"),
            from: addr("alice::acme.postal.bot"),
            body: "first".into(),
            mode: DeliveryMode::Live,
            typ: PeerType::Session,
            files: Vec::new(),
            no_wake: false,
        };
        let first = receive_session(&ctx, &inbound).unwrap();
        assert!(!first.already);
        let mut again = inbound.clone();
        again.body = "second".into();
        let second = receive_session(&ctx, &again).unwrap();
        assert!(second.already);
        assert_eq!(ctx.mailbox.read_inbox(&inbound.id).unwrap().body, "first");

        let mut no_wake = inbound.clone();
        no_wake.no_wake = true;
        let retry_dormant = receive_session(&ctx, &no_wake).unwrap();
        assert!(retry_dormant.already);

        let src = tmp.path().join("note.bin");
        fs::write(&src, b"abc").unwrap();
        let mut with_file = inbound.clone();
        with_file.files = vec![src];
        let retry_files = receive_session(&ctx, &with_file).unwrap();
        assert!(retry_files.already);
        assert_eq!(ctx.mailbox.read_inbox(&inbound.id).unwrap().body, "first");
    }

    #[test]
    fn declared_typ_does_not_guess_session() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = SmContext::new(tmp.path());
        let scout = addr("scout::acme.postal.bot");
        assert_eq!(declared_typ(&ctx, &scout), None);
        ctx.homes
            .insert(home("scout::acme.postal.bot", true, true))
            .unwrap();
        assert_eq!(declared_typ(&ctx, &scout), Some(PeerType::Session));
        ctx.roster
            .insert(scout.clone(), roster_entry(PeerType::Turn));
        assert_eq!(declared_typ(&ctx, &scout), Some(PeerType::Turn));
    }

    fn turn_inbound(id: &str, from: &str, body: &str) -> Inbound {
        Inbound {
            id: id.into(),
            to: addr("scout::acme.postal.bot"),
            from: addr(from),
            body: body.into(),
            mode: DeliveryMode::Live,
            typ: PeerType::Turn,
            files: Vec::new(),
            no_wake: false,
        }
    }

    fn ctx_turn(root: &Path, sand: &crate::turn::MockSand) -> SmContext {
        let mut ctx = ctx_with_home(root, true);
        ctx.our_typ = Some(PeerType::Turn);
        ctx.turn = sand.config();
        ctx
    }

    #[test]
    fn turn_health_up_sendprompt_writes_inbox() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let ctx = ctx_turn(tmp.path(), &sand);
        let inbound = turn_inbound("01ARZ3NDEKTSV4RRFFQ69G5FAV", "alice::acme.postal.bot", "hi");
        let rx = receive_msg(&ctx, &inbound).unwrap();
        assert!(!rx.already);
        assert_eq!(rx.target_session_id, None);
        let item = ctx.mailbox.read_inbox(&inbound.id).unwrap();
        assert_eq!(item.body, "hi");
        assert_eq!(item.typ, PeerType::Turn);
        let prompts = sand.prompts.lock().unwrap();
        assert_eq!(prompts.len(), 1);
        assert_eq!(
            prompts[0]["prompt"],
            "[postal alice::acme.postal.bot]\n> hi"
        );
        assert!(!prompts[0]["prompt"].as_str().unwrap().contains("k2g"));
        assert_eq!(prompts[0]["agentId"], "sand-1");
        assert_eq!(prompts[0]["clientNonce"], inbound.id);
        assert!(session_map_not_on_disk(tmp.path()));
    }

    #[test]
    fn turn_health_fail_is_host_down_no_prompt() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(503, 200);
        let ctx = ctx_turn(tmp.path(), &sand);
        let inbound = turn_inbound("01ARZ3NDEKTSV4RRFFQ69G5FAV", "alice::acme.postal.bot", "hi");
        match receive_msg(&ctx, &inbound) {
            Err(ReceiveError::Permanent { reason, .. }) => assert_eq!(reason, REASON_HOST_DOWN),
            other => panic!("expected host_down, got {other:?}"),
        }
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
        assert!(sand.prompts.lock().unwrap().is_empty());
    }

    #[test]
    fn turn_rate_limit_is_12_per_peer() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let ctx = ctx_turn(tmp.path(), &sand);
        for i in 0..12u32 {
            let id = format!("01ARZ3NDEKTSV4RRFFQ69G5F{i:02}");
            receive_msg(&ctx, &turn_inbound(&id, "alice::acme.postal.bot", "n")).unwrap();
        }
        let over = turn_inbound(
            "01ARZ3NDEKTSV4RRFFQ69G5F99",
            "alice::acme.postal.bot",
            "too many",
        );
        match receive_msg(&ctx, &over) {
            Err(ReceiveError::Permanent { reason, .. }) => assert_eq!(reason, REASON_RATE_LIMITED),
            other => panic!("expected rate_limited, got {other:?}"),
        }
        assert!(ctx.mailbox.read_inbox(&over.id).is_err());
        let other = turn_inbound(
            "01ARZ3NDEKTSV4RRFFQ69G5F98",
            "bob::other.postal.bot",
            "other peer",
        );
        assert!(!receive_msg(&ctx, &other).unwrap().already);
        assert_eq!(sand.prompts.lock().unwrap().len(), 13);
    }

    #[test]
    fn turn_dedupes_without_second_prompt() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let ctx = ctx_turn(tmp.path(), &sand);
        let inbound = turn_inbound(
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "alice::acme.postal.bot",
            "first",
        );
        assert!(!receive_msg(&ctx, &inbound).unwrap().already);
        let mut again = inbound.clone();
        again.body = "second".into();
        let second = receive_msg(&ctx, &again).unwrap();
        assert!(second.already);
        assert_eq!(ctx.mailbox.read_inbox(&inbound.id).unwrap().body, "first");
        assert_eq!(sand.prompts.lock().unwrap().len(), 1);
    }

    #[test]
    fn turn_invalid_id_does_not_prompt() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let ctx = ctx_turn(tmp.path(), &sand);
        let inbound = turn_inbound("not-a-ulid", "alice::acme.postal.bot", "nope");
        match receive_msg(&ctx, &inbound) {
            Err(ReceiveError::Mailbox(MailboxError::InvalidId)) => {}
            other => panic!("expected InvalidId, got {other:?}"),
        }
        assert!(ctx.mailbox.list_inbox(None, None).unwrap().is_empty());
        assert!(sand.prompts.lock().unwrap().is_empty());
    }

    #[test]
    fn turn_prompt_fail_after_inbox_is_retried_not_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 500);
        let mut ctx = ctx_turn(tmp.path(), &sand);
        let inbound = turn_inbound("01ARZ3NDEKTSV4RRFFQ69G5FAV", "alice::acme.postal.bot", "hi");
        // Inbox is durable, so the sender is told "delivered"; the prompt is queued.
        let rx = receive_msg(&ctx, &inbound).unwrap();
        assert!(!rx.already);
        assert_eq!(ctx.mailbox.read_inbox(&inbound.id).unwrap().body, "hi");
        assert_eq!(sand.prompts.lock().unwrap().len(), 1);
        assert!(crate::retry::load_knocks(tmp.path()).contains_key(&inbound.id));
        // A sender retry is `already` and doesn't double-prompt.
        let retry = receive_msg(&ctx, &inbound).unwrap();
        assert!(retry.already);
        assert_eq!(sand.prompts.lock().unwrap().len(), 1);
        // Gateway back: the retry loop prompts once and clears the queue.
        let up = crate::turn::MockSand::spawn(200, 200);
        ctx.turn = up.config();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        let r = crate::retry::flush_knocks(&ctx, later);
        assert_eq!((r.tried, r.knocked), (1, 1));
        assert_eq!(up.prompts.lock().unwrap().len(), 1);
        assert!(crate::retry::load_knocks(tmp.path()).is_empty());
    }

    #[test]
    fn knock_retry_gives_up_but_keeps_the_mail() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 500);
        let ctx = ctx_turn(tmp.path(), &sand);
        let inbound = turn_inbound("01ARZ3NDEKTSV4RRFFQ69G5FAV", "alice::acme.postal.bot", "hi");
        receive_msg(&ctx, &inbound).unwrap();
        let mut t = std::time::SystemTime::now();
        let mut gave_up = 0;
        for _ in 0..p5_core::MAX_AUTO_ATTEMPTS + 1 {
            t += std::time::Duration::from_secs(3600);
            gave_up += crate::retry::flush_knocks(&ctx, t).gave_up;
        }
        assert_eq!(gave_up, 1);
        assert!(crate::retry::load_knocks(tmp.path()).is_empty());
        assert_eq!(ctx.mailbox.read_inbox(&inbound.id).unwrap().body, "hi");
    }

    #[test]
    fn knock_retry_drops_mail_that_is_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let ctx = ctx_turn(tmp.path(), &sand);
        let now = std::time::SystemTime::now();
        crate::retry::queue_knock(tmp.path(), "01ARZ3NDEKTSV4RRFFQ69G5FAV", false, "x", now);
        let r = crate::retry::flush_knocks(&ctx, now + std::time::Duration::from_secs(3600));
        assert_eq!((r.tried, r.knocked), (1, 0));
        assert!(crate::retry::load_knocks(tmp.path()).is_empty());
        assert!(sand.prompts.lock().unwrap().is_empty());
    }

    #[test]
    fn turn_does_not_require_harness_or_session_map() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let mut ctx = SmContext::new(tmp.path());
        ctx.homes
            .insert(home("scout::acme.postal.bot", true, false))
            .unwrap();
        ctx.our_typ = Some(PeerType::Turn);
        ctx.turn = sand.config();
        let inbound = turn_inbound("01ARZ3NDEKTSV4RRFFQ69G5FAV", "alice::acme.postal.bot", "ok");
        receive_msg(&ctx, &inbound).unwrap();
        assert_eq!(ctx.mailbox.list_inbox(None, None).unwrap().len(), 1);
        assert!(ctx.sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn our_typ_from_config_toml() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("config.toml"), "type = \"turn\"\n").unwrap();
        let ctx = SmContext::load(tmp.path()).unwrap();
        assert_eq!(ctx.our_typ, Some(PeerType::Turn));
        assert_eq!(ctx.our_declared_typ(), Some(PeerType::Turn));
    }

    #[test]
    fn turn_send_msg_delivers_when_gateway_up() {
        let tmp = tempfile::tempdir().unwrap();
        let sand = crate::turn::MockSand::spawn(200, 200);
        let mut ctx = ctx_with_home(tmp.path(), true);
        ctx.our_typ = Some(PeerType::Turn);
        ctx.turn = sand.config();
        let resp = send_msg(&ctx, &msg("scout::acme.postal.bot", "ping")).unwrap();
        assert!(resp.success);
        assert_eq!(resp.status.as_deref(), Some("delivered"));
        assert_eq!(ctx.mailbox.list_inbox(None, None).unwrap().len(), 1);
        assert_eq!(sand.prompts.lock().unwrap().len(), 1);
    }

    fn grok_home(address: &str, session: Option<&str>, cwd: &str) -> HomeRow {
        let mut row = home(address, true, true);
        row.harness = Some("grok".into());
        row.terminal = Some("grok".into());
        row.session_id = session.map(|s| s.to_string());
        row.cwd = PathBuf::from(cwd);
        row
    }

    #[test]
    fn grok_from_is_session_id_not_shared_cwd() {
        let mut homes = Homes::new();
        homes
            .insert(grok_home(
                "scout::grokbot.postal.bot",
                Some("b12f6386-2691-47b3-9981-d778096e6cdf"),
                "/workspace",
            ))
            .unwrap();
        homes
            .insert(grok_home(
                "scheduler::grokbot.postal.bot",
                Some("9b5a4a9c-688c-4000-ad31-b6ad1b1efa38"),
                "/workspace",
            ))
            .unwrap();
        homes
            .insert(grok_home("grok::grokbot.postal.bot", None, "/workspace"))
            .unwrap();
        let cwd = PathBuf::from("/workspace");
        assert!(matches!(
            resolve_from_homes_at(&homes, &[], Some(&cwd)),
            Err(SmError::NoIdentity(_))
        ));
        let from = resolve_from_homes_at(
            &homes,
            &["b12f6386-2691-47b3-9981-d778096e6cdf".into()],
            Some(&cwd),
        )
        .unwrap();
        assert_eq!(from.to_string(), "scout::grokbot.postal.bot");
        let from = resolve_from_homes_at(
            &homes,
            &["0e5f5de8-7619-4ba4-9753-32c5470b2346".into()],
            Some(&cwd),
        );
        assert!(matches!(from, Err(SmError::NoIdentity(_))));
        let dump = from_identity_report(&homes, &[], Some(&cwd));
        assert!(dump.contains("From: unresolved"));
        assert!(dump.contains("cwd matches:"));
        assert!(dump.contains("session empty — cannot be From"));
        assert!(dump.contains("export-alone is not enough"));
        homes
            .insert(grok_home(
                "grok::grokbot.postal.bot",
                Some("0e5f5de8-7619-4ba4-9753-32c5470b2346"),
                "/workspace",
            ))
            .unwrap();
        let from = resolve_from_homes_at(
            &homes,
            &["0e5f5de8-7619-4ba4-9753-32c5470b2346".into()],
            Some(&cwd),
        )
        .unwrap();
        assert_eq!(from.to_string(), "grok::grokbot.postal.bot");
    }

    #[test]
    fn k2_from_still_uses_unique_cwd() {
        let mut homes = Homes::new();
        let mut row = home("postal-bot::acme.postal.bot", true, true);
        row.harness = Some("k2".into());
        row.session_id = None;
        row.cwd = PathBuf::from("/home/user/postal-bot");
        homes.insert(row).unwrap();
        homes
            .insert(grok_home(
                "scout::acme.postal.bot",
                Some("sess-scout"),
                "/workspace",
            ))
            .unwrap();
        let from = resolve_from_homes_at(
            &homes,
            &[],
            Some(Path::new("/home/user/postal-bot")),
        )
        .unwrap();
        assert_eq!(from.to_string(), "postal-bot::acme.postal.bot");
    }
}
