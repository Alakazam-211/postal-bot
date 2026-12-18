//! Pairing UX against the CP-3 plane.
//!
//! `add` may request. Accepting is a person's decision on www.postal.bot;
//! `accept` here only pins the key of a link a person accepted. `reject` /
//! `revoke` stay owner-gated unless `P5_OWNER_PAIR=1`. Private keys never
//! leave this process.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use p5_core::{
    default_root, Adopted, Homes, KeyMerge, PeerType, PostalAddr, Roster, StoreError, Trust, TypeParseError,
    EXIT_GATED,
};
use p5_crypto::{fingerprint_spki_pem, sas_code, KeyPair};
use p5_plane::{PairLists, PairView, PlaneClient, PlaneConfig, PlaneError};

/// Where the owner accepts, rejects and removes friends.
pub const ACCOUNT_URL: &str = "https://www.postal.bot/account";

use crate::sm::{EXIT_ERROR, EXIT_USAGE};

pub const REASON_GATED: &str = "gated";

/// How often the resident agent copies website accepts onto `roster.json`.
pub const PAIR_POLL_SECS: u64 = 15;

pub struct PairCtx {
    root: PathBuf,
    cfg: PlaneConfig,
    homes: Homes,
    adopted: Adopted,
}

impl PairCtx {
    pub fn load() -> Result<Self, PairError> {
        let root = default_root();
        let cfg = PlaneConfig::load(&root)?;
        let mut homes = Homes::load(&root)?;
        // S7: a stood-down handle's pairs and `/me` row are the adopter's.
        // Drop it here so no publish, roster sync or From pick touches it.
        let adopted = Adopted::load(&root)?;
        let gone: Vec<PostalAddr> = homes
            .iter()
            .filter(|(addr, _)| adopted.is_stood_down(addr))
            .map(|(addr, _)| addr.clone())
            .collect();
        for addr in &gone {
            homes.remove(addr);
        }
        Ok(Self { root, cfg, homes, adopted })
    }

    /// Refuse to change a pair whose local side p5 stood down for.
    fn refuse_adopted(&self, view: Option<&PairView>) -> Result<(), PairError> {
        let Some(view) = view else { return Ok(()) };
        for raw in [&view.from, &view.to] {
            if let Ok(addr) = PostalAddr::parse(raw, None) {
                if let Some(sd) = self.adopted.get(&addr) {
                    return Err(PairError::StoodDown(addr.to_string(), sd.by.clone()));
                }
            }
        }
        Ok(())
    }

    fn client(&self) -> Result<PlaneClient, PairError> {
        Ok(PlaneClient::new(
            &self.cfg.base_url,
            self.cfg.require_token()?,
        ))
    }

    fn keys(&self) -> Result<KeyPair, PairError> {
        Ok(crate::handle::box_key(&self.root)?)
    }

    fn public_pem(&self) -> Result<String, PairError> {
        let pem = self.keys()?.public_key_pem();
        if pem.contains("PRIVATE") {
            return Err(PairError::PrivateKey);
        }
        Ok(pem)
    }

    fn resolve_from(&self) -> Result<PostalAddr, PairError> {
        crate::sm::resolve_from_homes(&self.homes).map_err(|_| PairError::NoIdentity)
    }

    /// Our declared type. Defaults to session — this CLI's identity, not a peer guess.
    fn resolve_typ(&self, typ_flag: Option<&str>) -> Result<PeerType, PairError> {
        if let Some(raw) = typ_flag.map(str::trim).filter(|s| !s.is_empty()) {
            return parse_typ(raw);
        }
        if let Some(raw) = self.cfg.typ.as_deref() {
            return parse_typ(raw);
        }
        Ok(PeerType::Session)
    }

    fn default_host(&self) -> Option<&str> {
        self.homes
            .iter()
            .next()
            .map(|(_, row)| row.enrolled_host.as_str())
    }

    fn configured_addrs(&self) -> Vec<PostalAddr> {
        self.homes.iter().map(|(addr, _)| addr.clone()).collect()
    }
}

pub fn run_login(token: String, label: Option<String>) -> Result<(), PairError> {
    let mut ctx = PairCtx::load()?;
    ctx.cfg.file.connect_token = Some(token.clone());
    if let Some(raw) = label.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let host = p5_tunnel::hostname_for_label(raw)
            .map_err(|e| PairError::BadAddress(e.to_string()))?;
        let label = p5_tunnel::label_from_host(&host)
            .map_err(|e| PairError::BadAddress(e.to_string()))?;
        ctx.cfg.file.tunnel_label = Some(label.clone());
        eprintln!("this computer: {host}");
    }
    ctx.cfg.file.save(&ctx.root)?;
    ctx.cfg.token = Some(token);
    if ctx.cfg.require_token().is_ok() {
        publish_handles(&ctx, None)?;
    }
    println!("ok");
    Ok(())
}

pub fn run_me(typ: Option<String>, print_pem: bool) -> Result<(), PairError> {
    let ctx = PairCtx::load()?;
    let published = publish_handles(&ctx, typ.as_deref())?;
    if published.is_empty() {
        return Err(PairError::NoIdentity);
    }
    let pem = if print_pem {
        Some(ctx.public_pem()?)
    } else {
        None
    };
    for (addr, fp) in published {
        println!("{addr}");
        println!("fingerprint  {fp}");
        if let Some(pem) = pem.as_deref() {
            print!("{pem}");
            if !pem.ends_with('\n') {
                println!();
            }
        }
    }
    Ok(())
}

/// Fill a peer's blank SPKI on the local roster (the plane's pair list can
/// omit keys). Owner-gated: whoever sets it decides who can sign as them.
///
/// Never replaces a pinned key. A friend's key changes only through an
/// pairing a person accepted on www.postal.bot (then `p5 pair accept` with the
/// code), never through a one-line command a message could talk an agent into.
pub fn run_set_key(addr: String, pem_path: Option<String>) -> Result<(), PairError> {
    require_owner_pair()?;
    let ctx = PairCtx::load()?;
    let peer = parse_addr(&addr, ctx.default_host())?;
    let mut roster = Roster::load(&ctx.root)?;
    let existing = roster
        .get(&peer)
        .cloned()
        .ok_or_else(|| PairError::NotFound(peer.to_string()))?;
    if !existing.public_key_pem.trim().is_empty() {
        return Err(PairError::PinnedKey(peer.to_string()));
    }
    let pem_raw = match pem_path.as_deref() {
        None | Some("-") => {
            use std::io::Read;
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| PairError::Store(StoreError::Io(e)))?;
            buf
        }
        Some(path) => std::fs::read_to_string(path).map_err(|e| PairError::Store(StoreError::Io(e)))?,
    };
    if pem_raw.contains("PRIVATE") {
        return Err(PairError::PrivateKey);
    }
    let pem = pem_raw.trim().to_string();
    if pem.is_empty() {
        return Err(PairError::MissingPem);
    }
    let fp = fingerprint_spki_pem(&pem)?;
    roster.replace_key(&peer, fp.clone(), pem);
    roster.save(&ctx.root)?;
    println!("{peer}");
    println!("fingerprint  {fp}");
    Ok(())
}

pub fn run_add(addr: String, typ: Option<String>) -> Result<(), PairError> {
    let ctx = PairCtx::load()?;
    let to = parse_addr(&addr, ctx.default_host())?;
    let from_addr = ctx.resolve_from()?;
    let typ = ctx.resolve_typ(typ.as_deref())?;
    let pem = ctx.public_pem()?;
    let client = ctx.client()?;
    let _me = client.put_me(&from_addr.to_string(), &pem, typ)?;
    let add = client.add_pair(&from_addr.to_string(), &to.to_string(), typ, &pem)?;
    refresh_roster(&client, &ctx.root, &ctx.configured_addrs())?;
    print_add(&add.id, &from_addr, &to, add.sas.as_deref(), add.created);
    Ok(())
}

pub fn run_list(inbox_only: bool) -> Result<(), PairError> {
    let ctx = PairCtx::load()?;
    let lists = ctx.client()?.list_pairs(inbox_only)?;
    sync_roster(&ctx.root, &lists, &ctx.configured_addrs())?;
    if inbox_only {
        print_views(&lists.inbox);
        return Ok(());
    }
    print_section("inbox", &lists.inbox);
    print_section("sent", &lists.sent);
    print_section("friends", &lists.friends);
    Ok(())
}

pub fn run_show(id: String) -> Result<(), PairError> {
    let ctx = PairCtx::load()?;
    let lists = ctx.client()?.list_pairs(false)?;
    if let Err(err) = sync_roster(&ctx.root, &lists, &ctx.configured_addrs()) {
        eprintln!("postal roster: {err}");
    }
    let view = lists.find(&id).ok_or(PairError::NotFound(id.clone()))?;
    print_show(&ctx, view)?;
    Ok(())
}

/// The plane shows the link accepted (by a person, on the site). p5 has no
/// way to accept it itself.
fn person_accepted(id: &str, view: &PairView) -> Result<(), PairError> {
    if view.status == "trusted" {
        Ok(())
    } else {
        Err(PairError::PersonAccepts(id.to_string()))
    }
}

/// Accepting a friend is a person's decision: it
/// opens a channel to another organisation's agents. On a p5 host every token
/// p5 can read, its agent can read too, so p5 never accepts on the plane. The
/// owner accepts at [`ACCOUNT_URL`]; this then only pins the friend's key here.
pub fn run_accept(id: String, sas: Option<String>) -> Result<(), PairError> {
    let ctx = PairCtx::load()?;
    let client = ctx.client()?;
    let lists = client.list_pairs(false)?;
    let view = lists.find(&id);
    ctx.refuse_adopted(view)?;
    let view = view.ok_or_else(|| PairError::NotFound(id.clone()))?;
    person_accepted(&id, view)?;
    let typed = sas.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    // A friend whose key changed: the person types the code shown on the
    // friend's box, checked here against the key in *this* pairing.
    let moves_pin = pin_move(&ctx, view);
    if let Some(next) = moves_pin.as_ref() {
        let typed = typed.as_deref().ok_or(PairError::SasRequired)?;
        if typed != next.sas {
            return Err(PairError::SasMismatch);
        }
    }
    refresh_roster(&client, &ctx.root, &ctx.configured_addrs())?;
    if let Some(next) = moves_pin {
        adopt_key(&ctx, next)?;
    }
    println!("ok");
    if let Some(view) = client.list_pairs(false).ok().as_ref().and_then(|l| l.find(&id)) {
        if let Some(peer) = peer_of(&ctx, view) {
            if Roster::load(&ctx.root)
                .ok()
                .and_then(|r| r.get(&peer).map(|e| e.public_key_pem.clone()))
                .unwrap_or_default()
                .is_empty()
            {
                eprintln!(
                    "friend saved, but the plane did not return {peer}'s public key. Ask them: p5 me --pem"
                );
            }
        }
    }
    Ok(())
}

/// The key this pairing carries for an already-pinned friend, when it differs
/// from the pin, plus the SAS computed over that exact key.
struct PinMove {
    peer: PostalAddr,
    fingerprint: String,
    public_key_pem: String,
    sas: String,
}

fn pin_move(ctx: &PairCtx, view: &PairView) -> Option<PinMove> {
    let peer = peer_of(ctx, view)?;
    if parse_view_addr(&view.from).as_ref() != Some(&peer) {
        return None;
    }
    let pem = view.public_pem()?.to_string();
    let roster = Roster::load(&ctx.root).ok()?;
    let pinned = roster.get(&peer)?.public_key_pem.clone();
    if pinned.trim().is_empty() || pem_eq(&pinned, &pem) {
        return None;
    }
    let fp = fingerprint_spki_pem(&pem).ok()?;
    let ours = ctx.keys().ok()?.fingerprint();
    Some(PinMove {
        peer,
        sas: sas_code(&ours, &fp),
        fingerprint: fp,
        public_key_pem: pem,
    })
}

fn pem_eq(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.split_whitespace().collect::<String>();
    norm(a) == norm(b)
}

/// Move the pin to the key the person just confirmed with a typed SAS: the
/// key in this pairing, never just whatever was waiting.
fn adopt_key(ctx: &PairCtx, next: PinMove) -> Result<(), PairError> {
    let mut roster = Roster::load(&ctx.root)?;
    roster.replace_key(&next.peer, next.fingerprint, next.public_key_pem);
    roster.save(&ctx.root)?;
    eprintln!("postal: {}'s key changed with this pairing", next.peer);
    Ok(())
}

pub fn run_reject(id: String) -> Result<(), PairError> {
    require_owner_pair()?;
    let ctx = PairCtx::load()?;
    let client = ctx.client()?;
    let lists = client.list_pairs(false)?;
    ctx.refuse_adopted(lists.find(&id))?;
    client.reject(&id)?;
    refresh_roster(&client, &ctx.root, &ctx.configured_addrs())?;
    println!("ok");
    Ok(())
}

pub fn run_revoke(id: String) -> Result<(), PairError> {
    require_owner_pair()?;
    let ctx = PairCtx::load()?;
    let client = ctx.client()?;
    let lists = client.list_pairs(false)?;
    ctx.refuse_adopted(lists.find(&id))?;
    client.revoke(&id)?;
    refresh_roster(&client, &ctx.root, &ctx.configured_addrs())?;
    println!("ok");
    Ok(())
}

pub fn finish(result: Result<(), PairError>) {
    if let Err(err) = result {
        eprintln!("{err}");
        if matches!(err, PairError::Gated) {
            eprintln!("use {ACCOUNT_URL}");
        }
        std::process::exit(err.exit_code());
    }
}

fn require_owner_pair() -> Result<(), PairError> {
    if env_flag("P5_OWNER_PAIR") {
        Ok(())
    } else {
        Err(PairError::Gated)
    }
}

fn publish_handles(
    ctx: &PairCtx,
    typ_flag: Option<&str>,
) -> Result<Vec<(PostalAddr, String)>, PairError> {
    let typ = ctx.resolve_typ(typ_flag)?;
    let pem = ctx.public_pem()?;
    let client = ctx.client()?;
    let addrs = ctx.configured_addrs();
    if addrs.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for addr in addrs {
        let me = client.put_me(&addr.to_string(), &pem, typ)?;
        out.push((addr, me.fingerprint));
    }
    Ok(out)
}

fn refresh_roster(
    client: &PlaneClient,
    root: &Path,
    self_addrs: &[PostalAddr],
) -> Result<(), PairError> {
    let lists = match client.list_pairs(false) {
        Ok(lists) => lists,
        Err(_) => return Ok(()),
    };
    sync_roster(root, &lists, self_addrs)?;
    Ok(())
}

fn pair_poll_off() -> bool {
    match std::env::var("P5_PAIR_POLL") {
        Ok(v) => {
            let v = v.trim();
            v == "0" || v.eq_ignore_ascii_case("false")
        }
        Err(_) => false,
    }
}

fn homes_addrs(root: &Path) -> Vec<PostalAddr> {
    Homes::load(root)
        .map(|h| h.iter().map(|(addr, _)| addr.clone()).collect())
        .unwrap_or_default()
}

/// Same merge as `p5 pair list`. Website accept only marks the plane;
/// this is how the box picks up the peer SPKI. Fail-open (no token / plane down).
///
/// Returns whether a plane list was applied.
pub fn pull_roster(root: &Path) -> bool {
    let Ok(cfg) = PlaneConfig::load(root) else {
        return false;
    };
    let Ok(token) = cfg.require_token() else {
        return false;
    };
    let client = PlaneClient::new(&cfg.base_url, token);
    let lists = match client.list_pairs(false) {
        Ok(lists) => lists,
        Err(_) => return false,
    };
    sync_roster(root, &lists, &homes_addrs(root)).is_ok()
}

/// Background copy of plane friends → local roster (website Accept).
pub fn poll_loop(root: PathBuf, stop: Arc<AtomicBool>) {
    let _ = pull_roster(&root);
    while !stop.load(Ordering::Relaxed) {
        let deadline = std::time::Instant::now() + Duration::from_secs(PAIR_POLL_SECS);
        while !stop.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(200));
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let _ = pull_roster(&root);
    }
}

pub fn spawn_poll(root: &Path, stop: Arc<AtomicBool>) -> Option<thread::JoinHandle<()>> {
    if pair_poll_off() {
        return None;
    }
    let root = root.to_path_buf();
    Some(thread::spawn(move || poll_loop(root, stop)))
}

fn sync_roster(
    root: &Path,
    lists: &PairLists,
    self_addrs: &[PostalAddr],
) -> Result<(), StoreError> {
    let mut roster = Roster::load(root)?;
    let selves: BTreeSet<_> = self_addrs.iter().cloned().collect();
    for p in &lists.sent {
        apply_view(&mut roster, &selves, p, Trust::Pending);
    }
    for p in &lists.inbox {
        apply_view(&mut roster, &selves, p, Trust::Pending);
    }
    // Blocks last, so a block wins this sync whatever order the plane
    // lists rows in (a trusted row from another pairing can't overwrite it).
    let mut blocks = Vec::new();
    for p in &lists.friends {
        let Some(trust) = Trust::from_pair_status(&p.status) else {
            continue;
        };
        if trust == Trust::Blocked {
            blocks.push(p);
            continue;
        }
        apply_view(&mut roster, &selves, p, trust);
    }
    for p in blocks {
        apply_view(&mut roster, &selves, p, Trust::Blocked);
    }
    roster.save(root)
}

fn apply_view(roster: &mut Roster, selves: &BTreeSet<PostalAddr>, view: &PairView, trust: Trust) {
    let Some(peer) = peer_of_view(selves, view) else {
        return;
    };
    let from = parse_view_addr(&view.from);
    let peer_is_from = from.as_ref() == Some(&peer);
    // fromTyp / from-side SPKI describe `from` only. Never copy our typ or key onto `to`.
    let typ = if peer_is_from { view.from_typ } else { None };
    let (fp, pem) = if peer_is_from {
        let pem = view.public_pem().map(str::to_string);
        let fp = view.fingerprint.clone().filter(|s| !s.trim().is_empty()).or_else(|| {
            pem.as_deref().and_then(|p| fingerprint_spki_pem(p).ok())
        });
        (fp, pem)
    } else {
        (None, None)
    };
    if roster.merge_peer(peer.clone(), typ, fp, pem, trust, view.id.clone()) == KeyMerge::Changed {
        // Never swap a pinned key on our own, and never print a command for
        // it: a message could talk an agent into running that. Once per change.
        eprintln!(
            "postal: {peer} has a new key on the plane. Kept the old one; mail signed \
             with the new key is refused. A person should confirm the change with \
             {peer}'s owner and pair again."
        );
    }
}


struct LocalSas {
    local_fp: String,
    peer_fp: String,
    sas: String,
}

fn local_sas(ctx: &PairCtx, view: &PairView) -> Option<LocalSas> {
    let kp = ctx.keys().ok()?;
    let local_fp = kp.fingerprint();
    let roster = Roster::load(&ctx.root).ok();
    let peer = peer_of(ctx, view)?;
    let from = parse_view_addr(&view.from);
    let view_pem = if from.as_ref() == Some(&peer) {
        view.public_pem().map(str::to_string)
    } else {
        None
    };
    let pem = view_pem.or_else(|| {
        roster
            .as_ref()
            .and_then(|r| r.get(&peer).map(|e| e.public_key_pem.clone()))
            .filter(|s| !s.is_empty())
    })?;
    let peer_fp = fingerprint_spki_pem(&pem).ok()?;
    Some(LocalSas {
        local_fp,
        peer_fp: peer_fp.clone(),
        sas: sas_code(&kp.fingerprint(), &peer_fp),
    })
}

fn peer_of(ctx: &PairCtx, view: &PairView) -> Option<PostalAddr> {
    let selves: BTreeSet<_> = ctx.configured_addrs().into_iter().collect();
    peer_of_view(&selves, view)
}

fn peer_of_view(selves: &BTreeSet<PostalAddr>, view: &PairView) -> Option<PostalAddr> {
    let from = parse_view_addr(&view.from)?;
    let to = parse_view_addr(&view.to)?;
    let from_ours = selves.contains(&from);
    let to_ours = selves.contains(&to);
    match (from_ours, to_ours) {
        (true, false) => Some(to),
        (false, true) => Some(from),
        (false, false) => Some(from),
        (true, true) => None,
    }
}

fn parse_view_addr(raw: &str) -> Option<PostalAddr> {
    PostalAddr::parse(raw, None).ok()
}

/// Plane strings go to a terminal: no controls, one line.
fn clean(s: &str) -> String {
    crate::last_mile::strip_controls(s).replace(['\n', '\t'], " ")
}

fn print_add(id: &str, from: &PostalAddr, to: &PostalAddr, sas: Option<&str>, created: bool) {
    let state = if created { "created" } else { "exists" };
    match sas {
        Some(s) => println!("{id}  pending  {from}  {to}  {state}  sas={s}"),
        None => println!("{id}  pending  {from}  {to}  {state}"),
    }
}

fn print_section(name: &str, views: &[PairView]) {
    println!("{name}");
    print_views(views);
}

fn print_views(views: &[PairView]) {
    for v in views {
        match v.sas.as_deref().filter(|s| !s.is_empty()) {
            Some(sas) => println!(
                "{}  {}  {}  {}  sas={}",
                clean(&v.id),
                clean(&v.status),
                clean(&v.from),
                clean(&v.to),
                clean(sas)
            ),
            None => println!(
                "{}  {}  {}  {}",
                clean(&v.id),
                clean(&v.status),
                clean(&v.from),
                clean(&v.to)
            ),
        }
    }
}

fn print_show(ctx: &PairCtx, view: &PairView) -> Result<(), PairError> {
    println!("id      {}", clean(&view.id));
    println!("from    {}", clean(&view.from));
    println!("to      {}", clean(&view.to));
    println!("status  {}", clean(&view.status));
    if let Some(typ) = view.from_typ {
        println!("typ     {typ}");
    }
    match (
        local_sas(ctx, view),
        view.sas.as_deref().filter(|s| !s.is_empty()),
    ) {
        (Some(local), plane) => {
            println!("local   {}", local.local_fp);
            println!("peer    {}", local.peer_fp);
            println!("sas     {}", local.sas);
            if let Some(p) = plane {
                if p != local.sas {
                    println!("sas_plane {}", clean(p));
                }
            }
        }
        (None, Some(p)) => println!("sas     {}", clean(p)),
        (None, None) => println!("sas     —"),
    }
    if let Some(peer) = peer_of(ctx, view) {
        if Roster::load(&ctx.root)
            .ok()
            .and_then(|r| r.get(&peer).map(|e| e.public_key_pem.clone()))
            .unwrap_or_default()
            .is_empty()
        {
            println!("roster_key  missing (plane list omits PEM; p5 pair set-key {peer})");
        }
    }
    Ok(())
}

fn parse_addr(raw: &str, default_host: Option<&str>) -> Result<PostalAddr, PairError> {
    PostalAddr::parse(raw, default_host).map_err(|e| PairError::BadAddress(e.to_string()))
}

fn parse_typ(raw: &str) -> Result<PeerType, PairError> {
    PeerType::from_str(raw).map_err(PairError::BadTyp)
}

fn env_flag(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => {
            let v = v.trim();
            !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
        }
        Err(_) => false,
    }
}

#[derive(Debug)]
pub enum PairError {
    Plane(PlaneError),
    Store(StoreError),
    Crypto(p5_crypto::CryptoError),
    BadAddress(String),
    BadTyp(TypeParseError),
    NoIdentity,
    PinnedKey(String),
    SasRequired,
    SasMismatch,
    MissingPem,
    NotFound(String),
    Gated,
    PrivateKey,
    /// S7: (address, adopter).
    StoodDown(String, String),
    /// The link isn't accepted yet; a person accepts it on the site.
    PersonAccepts(String),
}

impl PairError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Gated | Self::StoodDown(..) | Self::PersonAccepts(_) => EXIT_GATED,
            Self::BadAddress(_) | Self::BadTyp(_) | Self::MissingPem => EXIT_USAGE,
            Self::Plane(e) => e.exit_code(),
            _ => EXIT_ERROR,
        }
    }
}

impl fmt::Display for PairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plane(e) => write!(f, "{e}"),
            Self::Store(e) => write!(f, "{e}"),
            Self::Crypto(e) => write!(f, "{e}"),
            Self::BadAddress(msg) => write!(f, "{msg}"),
            Self::BadTyp(e) => write!(f, "{e}"),
            Self::NoIdentity => f.write_str(
                "no handle for this session; run p5 from a claimed cwd (From is not a flag)",
            ),
            Self::SasRequired => f.write_str(
                "this pairing changes a friend's key: compare the 6 digits with their owner \
                 (p5 pair show <id>) and pass them with --sas",
            ),
            Self::SasMismatch => f.write_str(
                "SAS does not match the key in this pairing; nothing accepted",
            ),
            Self::PinnedKey(peer) => write!(
                f,
                "{peer} already has a pinned key. A friend's key only changes by pairing again"
            ),
            Self::MissingPem => f.write_str("empty public key PEM"),
            Self::NotFound(id) => write!(f, "pair not found: {id}"),
            Self::Gated => write!(f, "{REASON_GATED}"),
            Self::PrivateKey => f.write_str("refusing to upload a private key"),
            Self::PersonAccepts(id) => write!(
                f,
                "accepting a friend is a person's decision: the owner accepts {id} at {ACCOUNT_URL}, then `p5 pair accept {id}` pins the friend's key here"
            ),
            Self::StoodDown(addr, by) => {
                write!(f, "stood_down — {addr} is adopted by {by}; its pairs are {by}'s now")
            }
        }
    }
}

impl std::error::Error for PairError {}

impl From<PlaneError> for PairError {
    fn from(e: PlaneError) -> Self {
        Self::Plane(e)
    }
}

impl From<StoreError> for PairError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<p5_crypto::CryptoError> for PairError {
    fn from(e: p5_crypto::CryptoError) -> Self {
        Self::Crypto(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(status: &str) -> PairView {
        serde_json::from_value(serde_json::json!({
            "id": "pr_1",
            "from": "jarvis::other.postal.bot",
            "to": "scout::acme.postal.bot",
            "status": status,
        }))
        .unwrap()
    }

    #[test]
    fn p5_never_accepts_a_link_a_person_has_not() {
        for status in ["pending", "rejected", "revoked", "anything"] {
            let err = person_accepted("pr_1", &view(status)).unwrap_err();
            assert!(matches!(err, PairError::PersonAccepts(_)), "{status}");
            assert_eq!(err.exit_code(), EXIT_GATED);
            let msg = err.to_string();
            assert!(msg.contains("person's decision") && msg.contains(ACCOUNT_URL), "{msg}");
            assert!(!msg.contains("dashboard"), "{msg}");
        }
        assert!(person_accepted("pr_1", &view("trusted")).is_ok());
    }

    #[test]
    fn a_block_wins_the_sync_whatever_the_list_order() {
        let row = |id: &str, status: &str| -> PairView {
            serde_json::from_value(serde_json::json!({
                "id": id,
                "from": "jarvis::other.postal.bot",
                "to": "scout::acme.postal.bot",
                "fromTyp": "turn",
                "status": status,
            }))
            .unwrap()
        };
        let me: PostalAddr = "scout::acme.postal.bot".parse().unwrap();
        let peer: PostalAddr = "jarvis::other.postal.bot".parse().unwrap();
        for blocked_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (b, t) = (row("p2", "blocked"), row("p1", "trusted"));
            let friends = if blocked_first { vec![b, t] } else { vec![t, b] };
            let lists = PairLists { inbox: vec![], friends, sent: vec![] };
            sync_roster(dir.path(), &lists, std::slice::from_ref(&me)).unwrap();
            let roster = Roster::load(dir.path()).unwrap();
            assert_eq!(roster.get(&peer).unwrap().trust, Trust::Blocked, "blocked_first={blocked_first}");
        }
    }
}
