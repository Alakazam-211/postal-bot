//! Pairing CLI against a local mock plane (never hits k2.dev).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use p5_core::{HomeRow, Homes, PeerType, PostalAddr, Roster, RosterEntry, ToolFlags, Trust};
use p5_crypto::{fingerprint_spki_pem, sas_code, KeyPair};
use p5_plane::PairView;

fn p5() -> Command {
    Command::new(env!("CARGO_BIN_EXE_p5"))
}

fn isolate_pair_env(cmd: &mut Command) {
    cmd.env_remove("P5_OWNER_PAIR")
        .env_remove("P5_DEV_SECRET")
        .env_remove("P5_TYP")
        .env_remove("P5_CONNECT_TOKEN")
        .env_remove("P5_PLANE_URL");
}

fn seed_alice(root: &Path) {
    let address: PostalAddr = "alice::acme.postal.bot".parse().unwrap();
    let host = address.host().to_string();
    let mut homes = Homes::load(root).unwrap();
    if homes.get(&address).is_some() {
        return;
    }
    homes
        .insert(HomeRow {
            address,
            session_id: Some("alice".into()),
            cwd: root.to_path_buf(),
            inbox_root: None,
            launch: vec!["p5".into()],
            harness: Some("k2".into()),
            terminal: None,
            tools: ToolFlags {
                files: false,
                live_inject: true,
                wake: true,
            },
            enrolled_host: host,
        })
        .unwrap();
    homes.save(root).unwrap();
}

fn run_home(home: &Path, url: &str, args: &[&str], extra: &[(&str, &str)]) -> std::process::Output {
    seed_alice(home);
    let mut cmd = p5();
    isolate_pair_env(&mut cmd);
    cmd.env("P5_HOME", home)
        .env("P5_PLANE_URL", url)
        .env("P5_CONNECT_TOKEN", "k2c_test")
        .args(args);
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd.output()
        .unwrap_or_else(|err| panic!("run p5 {args:?}: {err}"))
}

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    path: String,
    auth: String,
    body: String,
}

struct MockPlane {
    url: String,
    state: Arc<Mutex<MockState>>,
}

struct MockState {
    requests: Vec<Recorded>,
    inbox: Vec<PairView>,
    friends: Vec<PairView>,
    sent: Vec<PairView>,
    pair_id: String,
    pair_sas: Option<String>,
}

impl MockPlane {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockState {
            requests: Vec::new(),
            inbox: Vec::new(),
            friends: Vec::new(),
            sent: Vec::new(),
            pair_id: "pair-1".into(),
            pair_sas: Some("482193".into()),
        }));
        let state2 = state.clone();
        thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            for _ in 0..2_000 {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_conn(stream, &state2);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{addr}"),
            state,
        }
    }

    fn requests(&self) -> Vec<Recorded> {
        self.state.lock().unwrap().requests.clone()
    }

    fn set_inbox(&self, inbox: Vec<PairView>) {
        self.state.lock().unwrap().inbox = inbox;
    }

    fn set_sent(&self, sent: Vec<PairView>) {
        self.state.lock().unwrap().sent = sent;
    }

    fn set_friends(&self, friends: Vec<PairView>) {
        self.state.lock().unwrap().friends = friends;
    }
}

fn handle_conn(
    mut stream: std::net::TcpStream,
    state: &Arc<Mutex<MockState>>,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let rec = match read_http(&mut stream) {
        Some(r) => r,
        None => return Ok(()),
    };
    let (status, body) = {
        let mut st = state.lock().unwrap();
        let reply = route(&rec, &st);
        st.requests.push(rec);
        reply
    };
    let resp = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        if (200..300).contains(&status) {
            "OK"
        } else {
            "ERR"
        },
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    Ok(())
}

fn read_http(stream: &mut std::net::TcpStream) -> Option<Recorded> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(rec) = parse_http(&buf) {
                    return Some(rec);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(_) => return None,
        }
    }
    parse_http(&buf)
}

fn parse_http(buf: &[u8]) -> Option<Recorded> {
    let raw = std::str::from_utf8(buf).ok()?;
    let (head, rest) = raw.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let start = lines.next()?;
    let mut parts = start.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut auth = String::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth = v.trim().to_string();
            }
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if rest.len() < content_len {
        return None;
    }
    Some(Recorded {
        method,
        path,
        auth,
        body: rest[..content_len].to_string(),
    })
}

fn route(rec: &Recorded, st: &MockState) -> (u16, String) {
    if !rec.auth.starts_with("Bearer k2c_") {
        return (401, r#"{"error":"unauthorized"}"#.into());
    }
    if rec.body.contains("PRIVATE") || rec.body.contains("BEGIN PRIVATE") {
        return (400, r#"{"error":"private key refused"}"#.into());
    }
    let (path, query) = rec.path.split_once('?').unwrap_or((rec.path.as_str(), ""));
    match (rec.method.as_str(), path) {
        ("PUT", "/postal/me") => {
            let v: serde_json::Value = serde_json::from_str(&rec.body).unwrap_or_default();
            let addr = v.get("addr").and_then(|a| a.as_str()).unwrap_or("");
            (
                200,
                format!(r#"{{"ok":true,"addr":"{addr}","fingerprint":"aa"}}"#),
            )
        }
        ("POST", "/postal/pair") => {
            let sas = st
                .pair_sas
                .as_deref()
                .map(|s| format!("\"{s}\""))
                .unwrap_or_else(|| "null".into());
            (
                200,
                format!(
                    r#"{{"ok":true,"id":"{}","created":true,"sas":{sas}}}"#,
                    st.pair_id
                ),
            )
        }
        ("GET", "/postal/pairs") => {
            let inbox = serde_json::to_string(&st.inbox).unwrap();
            if query.contains("inbox=1") {
                (200, format!(r#"{{"inbox":{inbox}}}"#))
            } else {
                let friends = serde_json::to_string(&st.friends).unwrap();
                let sent = serde_json::to_string(&st.sent).unwrap();
                (
                    200,
                    format!(r#"{{"inbox":{inbox},"friends":{friends},"sent":{sent}}}"#),
                )
            }
        }
        ("POST", p) if p.starts_with("/postal/pair/") && p.ends_with("/accept") => {
            (200, r#"{"ok":true}"#.into())
        }
        ("POST", p) if p.starts_with("/postal/pair/") && p.ends_with("/reject") => {
            (200, r#"{"ok":true}"#.into())
        }
        ("POST", p) if p.starts_with("/postal/pair/") && p.ends_with("/revoke") => {
            (200, r#"{"ok":true}"#.into())
        }
        _ => (404, r#"{"error":"not found"}"#.into()),
    }
}

fn view(
    id: &str,
    from: &str,
    to: &str,
    status: &str,
    sas: &str,
    typ: PeerType,
    pem: &str,
) -> PairView {
    view_opt(id, from, to, status, Some(sas), Some(typ), Some(pem))
}

fn view_opt(
    id: &str,
    from: &str,
    to: &str,
    status: &str,
    sas: Option<&str>,
    typ: Option<PeerType>,
    pem: Option<&str>,
) -> PairView {
    PairView {
        id: id.into(),
        from: from.into(),
        to: to.into(),
        from_handle: Some(from.split("::").next().unwrap_or(from).into()),
        from_host: Some(from.split("::").nth(1).unwrap_or("").into()),
        from_typ: typ,
        owner_email: None,
        owner_name: None,
        sas: sas.map(str::to_string),
        status: status.into(),
        epoch: 0,
        public_key_pem: pem.map(str::to_string),
        public_key_pem_camel: None,
        fingerprint: pem.and_then(|p| fingerprint_spki_pem(p).ok()),
    }
}

fn tmp_home() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[test]
fn pair_add_publishes_me_then_pair() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let out = run_home(
        home.path(),
        &mock.url,
        &["pair", "add", "scout::acme.postal.bot"],
        &[],
    );
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("pair-1"));
    assert!(text.contains("alice::acme.postal.bot"));
    assert!(text.contains("scout::acme.postal.bot"));
    assert!(text.contains("sas=482193"));

    let reqs = mock.requests();
    assert!(
        reqs.iter()
            .any(|r| r.method == "PUT" && r.path == "/postal/me"),
        "expected PUT /postal/me, got {reqs:?}"
    );
    assert!(reqs
        .iter()
        .any(|r| r.method == "POST" && r.path == "/postal/pair"));
    for r in &reqs {
        assert_eq!(r.auth, "Bearer k2c_test");
        assert!(
            !r.body.contains("PRIVATE"),
            "private key leaked on {} {}: {}",
            r.method,
            r.path,
            r.body
        );
        if r.path == "/postal/me" || r.path == "/postal/pair" {
            assert!(r.body.contains("BEGIN PUBLIC KEY"));
            let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
            assert!(v["public_key_pem"]
                .as_str()
                .unwrap()
                .contains("BEGIN PUBLIC KEY"));
            assert!(!v.to_string().contains("PRIVATE"));
        }
    }
}

#[test]
fn pair_me_public_only() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let out = run_home(home.path(), &mock.url, &["me"], &[]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("alice::acme.postal.bot"));
    let reqs = mock.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "PUT");
    assert_eq!(reqs[0].path, "/postal/me");
    assert!(reqs[0].body.contains("BEGIN PUBLIC KEY"));
    assert!(!reqs[0].body.contains("PRIVATE"));
    let v: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(v["addr"], "alice::acme.postal.bot");
    assert_eq!(v["typ"], "session");
    assert!(v.get("private_key_pem").is_none());
}

#[test]
fn pair_list_and_show_sas() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let local = KeyPair::load_or_create(home.path()).unwrap();
    let peer = KeyPair::generate();
    let sas = sas_code(&local.fingerprint(), &peer.fingerprint());
    mock.set_inbox(vec![view(
        "pair-9",
        "scout::acme.postal.bot",
        "alice::acme.postal.bot",
        "pending",
        &sas,
        PeerType::Session,
        &peer.public_key_pem(),
    )]);

    let list = run_home(home.path(), &mock.url, &["pair", "list", "--inbox"], &[]);
    assert!(
        list.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&list.stderr)
    );
    let listed = String::from_utf8_lossy(&list.stdout);
    assert!(listed.contains("pair-9"));
    assert!(listed.contains("scout::acme.postal.bot"));
    assert!(listed.contains(&format!("sas={sas}")));

    let show = run_home(home.path(), &mock.url, &["pair", "show", "pair-9"], &[]);
    assert!(
        show.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&show.stderr)
    );
    let shown = String::from_utf8_lossy(&show.stdout);
    assert!(shown.contains("from    scout::acme.postal.bot"));
    assert!(shown.contains("to      alice::acme.postal.bot"));
    assert!(shown.contains("status  pending"));
    assert!(shown.contains(&format!("sas     {sas}")));
    assert!(shown.contains(&local.fingerprint()));
    assert!(shown.contains(&peer.fingerprint()));

    let roster = Roster::load(home.path()).unwrap();
    let peer_addr: PostalAddr = "scout::acme.postal.bot".parse().unwrap();
    let row = roster.get(&peer_addr).expect("roster updated");
    assert_eq!(row.typ, PeerType::Session);
    assert_eq!(row.trust, Trust::Pending);
    assert_eq!(row.pair_id, "pair-9");
    assert_eq!(row.public_key_pem, peer.public_key_pem());
    assert_eq!(row.fingerprint, peer.fingerprint());
}

#[test]
fn p5_never_accepts_a_pending_link_even_with_the_owner_flag() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let peer = KeyPair::generate();
    mock.set_inbox(vec![view(
        "pair-1",
        "scout::acme.postal.bot",
        "alice::acme.postal.bot",
        "pending",
        "482193",
        PeerType::Turn,
        &peer.public_key_pem(),
    )]);
    for flag in ["0", "1"] {
        let out = run_home(
            home.path(),
            &mock.url,
            &["pair", "accept", "pair-1", "--sas", "482193"],
            &[("P5_OWNER_PAIR", flag)],
        );
        assert_eq!(out.status.code(), Some(3), "flag={flag}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("person's decision"), "{err}");
        assert!(err.contains("https://www.postal.bot/account"), "{err}");
        assert!(!err.contains("dashboard"), "{err}");
    }
    assert!(
        !mock.requests().iter().any(|r| r.method == "POST"),
        "p5 must never POST an accept"
    );
}

#[test]
fn pair_accept_after_a_person_accepted_pins_without_posting() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let peer = KeyPair::generate();
    mock.set_inbox(vec![view(
        "pair-1",
        "scout::acme.postal.bot",
        "alice::acme.postal.bot",
        "trusted",
        "482193",
        PeerType::Turn,
        &peer.public_key_pem(),
    )]);
    let out = run_home(home.path(), &mock.url, &["pair", "accept", "pair-1"], &[]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reqs = mock.requests();
    assert!(
        !reqs.iter().any(|r| r.path.ends_with("/accept")),
        "p5 must never POST an accept, got {reqs:?}"
    );
}

#[test]
fn pair_reject_and_revoke_are_gated() {
    let home = tmp_home();
    let mock = MockPlane::start();
    for verb in ["reject", "revoke"] {
        let out = run_home(
            home.path(),
            &mock.url,
            &["pair", verb, "pair-1"],
            &[("P5_OWNER_PAIR", "0")],
        );
        assert_eq!(out.status.code(), Some(3), "{verb}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("gated"), "{verb}");
    }
    assert!(mock.requests().is_empty());
}

#[test]
fn pair_reject_and_revoke_with_owner_flag() {
    let home = tmp_home();
    for (verb, suffix) in [
        ("reject", "/postal/pair/pair-1/reject"),
        ("revoke", "/postal/pair/pair-1/revoke"),
    ] {
        let mock = MockPlane::start();
        let out = run_home(
            home.path(),
            &mock.url,
            &["pair", verb, "pair-1"],
            &[("P5_OWNER_PAIR", "1")],
        );
        assert!(
            out.status.success(),
            "{verb} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let reqs = mock.requests();
        assert!(
            reqs.iter().any(|r| r.method == "POST" && r.path == suffix),
            "{verb}: expected POST {suffix}, got {reqs:?}"
        );
        assert!(reqs.iter().all(|r| !r.body.contains("PRIVATE")));
    }
}

#[test]
fn login_writes_connect_token() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let mut cmd = p5();
    isolate_pair_env(&mut cmd);
    let out = cmd
        .env("P5_HOME", home.path())
        .env("P5_LOGIN_NO_START", "1")
        .env("P5_PLANE_URL", &mock.url)
        .args(["login", "--token", "k2c_saved", "--label", "acme"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reqs = mock.requests();
    assert!(
        !reqs.iter().any(|r| r.path == "/postal/me" || r.path.starts_with("/postal/pair")),
        "login without an addr must not PUT /postal/me: {reqs:?}"
    );
    let cfg_path = home.path().join("config.toml");
    let cfg = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(cfg.contains("k2c_saved"));
    assert!(cfg.contains("acme"), "{cfg}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn sent_without_peer_typ_does_not_invent_roster() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let ours = KeyPair::load_or_create(home.path()).unwrap();
    mock.set_sent(vec![view_opt(
        "pair-sent",
        "alice::acme.postal.bot",
        "scout::acme.postal.bot",
        "pending",
        None,
        None,
        Some(&ours.public_key_pem()),
    )]);
    let out = run_home(home.path(), &mock.url, &["pair", "list"], &[]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let roster = Roster::load(home.path()).unwrap();
    let scout: PostalAddr = "scout::acme.postal.bot".parse().unwrap();
    assert!(
        roster.get(&scout).is_none(),
        "must not guess typ for outbound peer"
    );
}

#[test]
fn friends_from_us_updates_peer_trust_not_keys() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let peer = KeyPair::generate();
    let ours = KeyPair::load_or_create(home.path()).unwrap();
    let scout: PostalAddr = "scout::acme.postal.bot".parse().unwrap();
    let mut roster = Roster::new();
    roster.insert(
        scout.clone(),
        RosterEntry {
            typ: PeerType::Turn,
            fingerprint: peer.fingerprint(),
            public_key_pem: peer.public_key_pem(),
            trust: Trust::Pending,
            pair_id: "old".into(),
            sand_uuid: None,
            tools: ToolFlags::default(),
            pending_key: None,
        },
    );
    roster.save(home.path()).unwrap();

    mock.set_friends(vec![view(
        "pair-f",
        "Alice::acme.postal.bot",
        "Scout::acme.postal.bot",
        "trusted",
        "000000",
        PeerType::Session,
        &ours.public_key_pem(),
    )]);
    let out = run_home(home.path(), &mock.url, &["pair", "list"], &[]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let loaded = Roster::load(home.path()).unwrap();
    let row = loaded.get(&scout).expect("existing peer kept");
    assert_eq!(row.typ, PeerType::Turn);
    assert_eq!(row.trust, Trust::Trusted);
    assert_eq!(row.pair_id, "pair-f");
    assert_eq!(row.public_key_pem, peer.public_key_pem());
    assert_eq!(row.fingerprint, peer.fingerprint());
}

#[test]
fn plane_key_change_waits_for_owner() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let pinned = KeyPair::generate();
    let swapped = KeyPair::generate();
    let scout: PostalAddr = "scout::acme.postal.bot".parse().unwrap();
    let mut roster = Roster::new();
    roster.insert(
        scout.clone(),
        RosterEntry {
            typ: PeerType::Session,
            fingerprint: pinned.fingerprint(),
            public_key_pem: pinned.public_key_pem(),
            trust: Trust::Trusted,
            pair_id: "pair-k".into(),
            sand_uuid: None,
            tools: ToolFlags::default(),
            pending_key: None,
        },
    );
    roster.save(home.path()).unwrap();

    // Plane now reports a different key for the same friend.
    mock.set_friends(vec![view(
        "pair-k",
        "scout::acme.postal.bot",
        "alice::acme.postal.bot",
        "trusted",
        "000000",
        PeerType::Session,
        &swapped.public_key_pem(),
    )]);
    let out = run_home(home.path(), &mock.url, &["pair", "list"], &[]);
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("new key"));
    let row = Roster::load(home.path()).unwrap().get(&scout).cloned().unwrap();
    assert_eq!(row.public_key_pem, pinned.public_key_pem(), "pin must not move");
    assert_eq!(
        row.pending_key.as_ref().map(|k| k.public_key_pem.as_str()),
        Some(swapped.public_key_pem().as_str())
    );

    // The warning names no command an agent could be talked into running.
    assert!(!String::from_utf8_lossy(&out.stderr).contains("P5_OWNER_PAIR"));
    // Seen again: still pending, no repeat warning.
    let again = run_home(home.path(), &mock.url, &["pair", "list"], &[]);
    assert!(!String::from_utf8_lossy(&again.stderr).contains("new key"));

    // set-key never replaces a pin, even with the owner flag.
    let scout_s = scout.to_string();
    let pem_path = home.path().join("other.pem");
    std::fs::write(&pem_path, swapped.public_key_pem()).unwrap();
    let pem_s = pem_path.to_string_lossy().into_owned();
    let out = run_home(
        home.path(),
        &mock.url,
        &["pair", "set-key", &scout_s, "--pem-file", &pem_s],
        &[("P5_OWNER_PAIR", "1")],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("pairing again"));
    let row = Roster::load(home.path()).unwrap().get(&scout).cloned().unwrap();
    assert_eq!(row.public_key_pem, pinned.public_key_pem());

    // A new pairing with scout moves the pin only with a typed SAS that
    // matches the key in that pairing.
    let ours = KeyPair::load_or_create(home.path()).unwrap();
    let real_sas = sas_code(&ours.fingerprint(), &swapped.fingerprint());
    mock.set_inbox(vec![view(
        "pair-k2",
        "scout::acme.postal.bot",
        "alice::acme.postal.bot",
        "trusted",
        &real_sas,
        PeerType::Session,
        &swapped.public_key_pem(),
    )]);
    let owner = [("P5_OWNER_PAIR", "1")];
    let out = run_home(home.path(), &mock.url, &["pair", "accept", "pair-k2"], &owner);
    assert!(!out.status.success(), "no typed SAS must refuse");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--sas"));
    let wrong = if real_sas == "000000" { "111111" } else { "000000" };
    let out = run_home(home.path(), &mock.url, &["pair", "accept", "pair-k2", "--sas", wrong], &owner);
    assert!(!out.status.success(), "wrong SAS must refuse");
    let row = Roster::load(home.path()).unwrap().get(&scout).cloned().unwrap();
    assert_eq!(row.public_key_pem, pinned.public_key_pem(), "pin unchanged after refusals");
    assert!(
        !mock.requests().iter().any(|r| r.path.ends_with("/accept")),
        "p5 never POSTs an accept"
    );
    let out = run_home(
        home.path(),
        &mock.url,
        &["pair", "accept", "pair-k2", "--sas", &real_sas],
        &owner,
    );
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let row = Roster::load(home.path()).unwrap().get(&scout).cloned().unwrap();
    assert_eq!(row.public_key_pem, swapped.public_key_pem());
    assert_eq!(row.fingerprint, swapped.fingerprint());
    assert!(row.pending_key.is_none());
}

#[test]
fn accept_without_key_in_view_does_not_adopt_stale_pending() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let pinned = KeyPair::generate();
    let stale = KeyPair::generate();
    let scout: PostalAddr = "scout::acme.postal.bot".parse().unwrap();
    let mut roster = Roster::new();
    roster.insert(
        scout.clone(),
        RosterEntry {
            typ: PeerType::Session,
            fingerprint: pinned.fingerprint(),
            public_key_pem: pinned.public_key_pem(),
            trust: Trust::Trusted,
            pair_id: "pair-a".into(),
            sand_uuid: None,
            tools: ToolFlags::default(),
            pending_key: Some(p5_core::PendingKey {
                fingerprint: stale.fingerprint(),
                public_key_pem: stale.public_key_pem(),
            }),
        },
    );
    roster.save(home.path()).unwrap();
    // The plane's view of the new pairing carries no key.
    mock.set_inbox(vec![view_opt(
        "pair-n",
        "scout::acme.postal.bot",
        "alice::acme.postal.bot",
        "trusted",
        Some("123456"),
        Some(PeerType::Session),
        None,
    )]);
    let out = run_home(
        home.path(),
        &mock.url,
        &["pair", "accept", "pair-n", "--sas", "123456"],
        &[("P5_OWNER_PAIR", "1")],
    );
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let row = Roster::load(home.path()).unwrap().get(&scout).cloned().unwrap();
    assert_eq!(row.public_key_pem, pinned.public_key_pem(), "SAS never covered the stale key");
}

#[test]
fn set_key_blank_fill_is_owner_gated() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let peer = KeyPair::generate();
    let scout: PostalAddr = "scout::acme.postal.bot".parse().unwrap();
    let mut roster = Roster::new();
    roster.insert(
        scout.clone(),
        RosterEntry {
            typ: PeerType::Session,
            fingerprint: String::new(),
            public_key_pem: String::new(),
            trust: Trust::Trusted,
            pair_id: "pair-b".into(),
            sand_uuid: None,
            tools: ToolFlags::default(),
            pending_key: None,
        },
    );
    roster.save(home.path()).unwrap();
    let pem_path = home.path().join("peer.pem");
    std::fs::write(&pem_path, peer.public_key_pem()).unwrap();
    let pem_s = pem_path.to_string_lossy().into_owned();
    let scout_s = scout.to_string();
    let args = ["pair", "set-key", scout_s.as_str(), "--pem-file", pem_s.as_str()];
    let out = run_home(home.path(), &mock.url, &args, &[("P5_OWNER_PAIR", "0")]);
    assert_eq!(out.status.code(), Some(3));
    assert!(Roster::load(home.path()).unwrap().get(&scout).unwrap().public_key_pem.is_empty());
    let out = run_home(home.path(), &mock.url, &args, &[("P5_OWNER_PAIR", "1")]);
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        Roster::load(home.path()).unwrap().get(&scout).unwrap().public_key_pem,
        peer.public_key_pem().trim()
    );
}

#[test]
fn unknown_friends_status_is_skipped() {
    let home = tmp_home();
    let mock = MockPlane::start();
    let peer = KeyPair::generate();
    mock.set_friends(vec![view(
        "pair-x",
        "scout::acme.postal.bot",
        "alice::acme.postal.bot",
        "accepted",
        "000000",
        PeerType::Session,
        &peer.public_key_pem(),
    )]);
    let out = run_home(home.path(), &mock.url, &["pair", "list"], &[]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let roster = Roster::load(home.path()).unwrap();
    let scout: PostalAddr = "scout::acme.postal.bot".parse().unwrap();
    assert!(
        roster.get(&scout).is_none(),
        "unknown status must not fail-open as trusted"
    );
}
