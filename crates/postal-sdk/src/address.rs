//! Postal addresses: `handle::label.postal.bot`, one spelling only.
//!
//! An address is signed into every wire message and bound into every seal, so
//! the SDK accepts only the canonical form: lowercase, no whitespace, nothing
//! to normalise. A host that takes user input lowercases and trims it first,
//! then calls [`Address::parse`]; what comes off the wire is never normalised.

use std::fmt;
use std::str::FromStr;

/// The one zone a v2 address may live under.
pub const ZONE: &str = "postal.bot";
/// Longest handle.
pub const MAX_HANDLE: usize = 64;
/// DNS label floor and ceiling (RFC 1035).
pub const MIN_LABEL: usize = 1;
pub const MAX_LABEL: usize = 63;
/// TURN host prefix. Copied from k2-dev-web `RESERVED_LABEL_PREFIXES`.
pub const TURN_PREFIX: &str = "turn-";
/// Labels the plane never lets anyone claim. Same names as the plane's own
/// list, which is the one that is enforced.
pub const RESERVED_LABELS: &[&str] = &[
    "www",
    "api",
    "app",
    "admin",
    "dashboard",
    "account",
    "billing",
    "k2",
    "k2c",
    "connect",
    "mail",
    "smtp",
    "send",
    "rsend",
    "resend",
    "bounce",
    "ns1",
    "ns2",
    "status",
    "help",
    "support",
    "blog",
    "docs",
    "k2-relay-probe",
    "cert",
    "relay",
    "edge",
    "frps",
    "db",
    "db-staging",
    "supabase",
    "dl",
    "auth",
    "push",
    "feedback",
    "mirror",
    "postal",
    "postalbot",
    "frp",
    "acme",
    "probe",
    "cli",
    "pd",
    "k5",
    "kessel",
];
/// Labels the relay reserves. The plane refuses a new claim for these too.
/// Some were claimed before the rule and stay valid, so this list only
/// limits new claims, never [`Address::parse`].
pub const RELAY_RESERVED_LABELS: &[&str] = &[
    "www", "app", "api", "admin", "dashboard", "console", "panel", "portal", "hub", "status",
    "health", "healthz", "metrics", "monitor", "grafana", "prometheus", "logs", "log", "debug",
    "internal", "system", "root", "ops", "infra", "ci", "cd", "build", "registry", "git",
    "repo", "frps", "frp", "supabase", "probe", "db", "db-staging", "mirror", "feedback", "ns",
    "ns1", "ns2", "mx", "mail", "smtp", "imap", "pop", "pop3", "webmail", "email", "ftp",
    "sftp", "dns", "cdn", "edge", "origin", "gateway", "proxy", "vhost", "static", "assets",
    "media", "img", "images", "files", "download", "downloads", "dl", "send", "rsend", "resend",
    "bounce", "autodiscover", "autoconfig", "mta-sts", "acme", "ssl", "tls", "cert", "certs",
    "ca", "secure", "login", "logout", "signin", "signup", "register", "auth", "oauth", "sso",
    "account", "accounts", "billing", "pay", "payment", "payments", "checkout", "pricing",
    "subscribe", "token", "verify", "verification", "k2", "k2dev", "k2connect", "connect",
    "companion", "daemon", "server", "tunnel", "alakazam", "alakazamlabs", "push", "relay",
    "cli", "pd", "postal", "postalbot", "about", "contact", "legal", "terms", "tos", "privacy",
    "careers", "jobs", "press", "brand", "blog", "docs", "doc", "help", "support", "kb", "home",
    "landing", "dev", "test", "testing", "staging", "stage", "prod", "production", "beta",
    "alpha", "demo", "sandbox", "preview", "abuse", "postmaster", "hostmaster", "webmaster",
    "security", "noc", "noreply", "no-reply", "info", "sales", "hello",
];
/// Shortest label the plane accepts for a **new** claim. Shorter live labels
/// still parse.
pub const MIN_CLAIM_LABEL: usize = 3;

/// A canonical Postal address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    handle: String,
    label: String,
    /// A partner brand's code (`handle::label.code.postal.bot`); `None` for a
    /// plain server (`handle::label.postal.bot`).
    code: Option<String>,
}

impl Address {
    /// Parse `handle::label.postal.bot` or, for a partner brand,
    /// `handle::label.code.postal.bot`.
    ///
    /// - handle: 1–64 of `[a-z0-9_-]`, starting with `[a-z0-9]`;
    /// - label: DNS 1–63 of `[a-z0-9-]`, starting and ending with `[a-z0-9]`,
    ///   no `--`, not all digits, not `turn-…` (see [`is_label`]);
    ///   hostname claim also uses [`is_claimable_label`] / [`RESERVED_LABELS`];
    /// - code (partner brands only): 2–16 of `[a-z0-9]`, starting with a
    ///   letter, not reserved (see [`is_code`]). Which codes exist is the
    ///   plane's registry; the SDK only checks the shape;
    /// - exactly one `::`, and the host is exactly `<label>.postal.bot` or
    ///   `<label>.<code>.postal.bot`.
    ///
    /// # Errors
    /// [`AddressError`] for anything else, including uppercase, whitespace,
    /// `@`, a bare label and a nested name.
    pub fn parse(s: &str) -> Result<Self, AddressError> {
        let (handle, host) = s.split_once("::").ok_or(AddressError::Separator)?;
        if !is_handle(handle) {
            return Err(AddressError::Handle);
        }
        let rest = host
            .strip_suffix(ZONE)
            .and_then(|l| l.strip_suffix('.'))
            .ok_or(AddressError::Host)?;
        let (label, code) = match rest.split_once('.') {
            None => (rest, None),
            Some((label, code)) if is_code(code) => (label, Some(code)),
            Some(_) => return Err(AddressError::Host),
        };
        if !is_label(label) {
            return Err(AddressError::Host);
        }
        Ok(Self {
            handle: handle.to_string(),
            label: label.to_string(),
            code: code.map(str::to_string),
        })
    }

    /// Build from parts, with the same rules as [`Address::parse`].
    ///
    /// # Errors
    /// [`AddressError::Handle`] or [`AddressError::Host`].
    pub fn new(handle: &str, label: &str) -> Result<Self, AddressError> {
        Self::parse(&format!("{handle}::{label}.{ZONE}"))
    }

    /// Build a partner-brand address `handle::label.code.postal.bot`.
    ///
    /// # Errors
    /// [`AddressError::Handle`] or [`AddressError::Host`].
    pub fn with_code(handle: &str, label: &str, code: &str) -> Result<Self, AddressError> {
        Self::parse(&format!("{handle}::{label}.{code}.{ZONE}"))
    }

    /// `scout` in `scout::acme.postal.bot`.
    #[must_use]
    pub fn handle(&self) -> &str {
        &self.handle
    }

    /// `acme` in `scout::acme.postal.bot`.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The partner brand's code, if any: `xb` in `scout::acme.xb.postal.bot`.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    /// `acme.postal.bot` or `acme.xb.postal.bot`, where live delivery goes
    /// (`https://<host>`). Show people the full address ([`Display`]), never
    /// the label alone: the code is part of who it is.
    #[must_use]
    pub fn host(&self) -> String {
        match &self.code {
            Some(c) => format!("{}.{c}.{ZONE}", self.label),
            None => format!("{}.{ZONE}", self.label),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.handle, self.host())
    }
}

impl FromStr for Address {
    type Err = AddressError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl serde::Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Address {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Why a string isn't a canonical address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    /// No `::`.
    Separator,
    /// The handle breaks the rules (or has a second `::`).
    Handle,
    /// The host isn't `<label>.postal.bot` with a valid label.
    Host,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Separator => "address must be handle::label.postal.bot",
            Self::Handle => "handle must be 1-64 of a-z 0-9 _ -, starting a-z or 0-9",
            Self::Host => {
                "host must be <label>.postal.bot or <label>.<code>.postal.bot (label: DNS 1-63; code: 2-16 a-z 0-9, starting a-z)"
            }
        })
    }
}

impl std::error::Error for AddressError {}

fn is_handle(h: &str) -> bool {
    let b = h.as_bytes();
    (1..=MAX_HANDLE).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// A Postal / Connect base label. Same DNS shape K2 0.46.17 and plane
/// `validateLabel` use: 1–63 LDH, no `--`, not all digits, no `turn-` prefix.
/// Hostname **claim** also consults [`RESERVED_LABELS`] via [`is_claimable_label`].
/// [`Address::parse`] uses this (so live labels like `z3` register and pair).
#[must_use]
pub fn is_label(l: &str) -> bool {
    let b = l.as_bytes();
    if !(MIN_LABEL..=MAX_LABEL).contains(&b.len()) {
        return false;
    }
    let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    if !edge(b[0]) || !edge(b[b.len() - 1]) {
        return false;
    }
    if !b.iter().all(|&c| edge(c) || c == b'-') {
        return false;
    }
    if b.windows(2).any(|w| w == b"--") {
        return false;
    }
    if b.iter().all(u8::is_ascii_digit) {
        return false;
    }
    !l.starts_with(TURN_PREFIX)
}

/// Codes no partner brand may take, besides every [`RESERVED_LABELS`] name.
pub const RESERVED_CODES: &[&str] = &[
    "k2", "k5", "postal", "bot", "dev", "test", "example", "invalid", "local", "localhost", "brand",
];

/// A partner brand code: 2–16 of `[a-z0-9]`, starting with a letter, not in
/// [`RESERVED_CODES`] or [`RESERVED_LABELS`]. Every code is also a valid label
/// shape, so keeping codes and labels apart (one namespace: a code never
/// equals a label) is the plane's job; the SDK can't see that registry.
#[must_use]
pub fn is_code(c: &str) -> bool {
    let b = c.as_bytes();
    (2..=16).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(|&x| x.is_ascii_lowercase() || x.is_ascii_digit())
        && !RESERVED_CODES.contains(&c)
        && !RESERVED_LABELS.contains(&c)
}

/// In [`RESERVED_LABELS`]. A new claim has more rules: [`is_claimable_label`].
#[must_use]
pub fn is_reserved_label(l: &str) -> bool {
    RESERVED_LABELS.contains(&l)
}

/// A label that may be newly claimed as a hostname: [`is_label`], at least
/// [`MIN_CLAIM_LABEL`] long, and in neither [`RESERVED_LABELS`] nor
/// [`RELAY_RESERVED_LABELS`]. Whether it is still free is the plane's answer.
#[must_use]
pub fn is_claimable_label(l: &str) -> bool {
    is_label(l)
        && l.len() >= MIN_CLAIM_LABEL
        && !is_reserved_label(l)
        && !RELAY_RESERVED_LABELS.contains(&l)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_addresses_parse_and_round_trip() {
        for s in [
            "scout::acme.postal.bot",
            "scout::z3.postal.bot",
            "scout::ab.postal.bot",
            "scout::a.postal.bot",
            "a::abc.postal.bot",
            "0_x-y::a-1.postal.bot",
            &format!("{}::{}.postal.bot", "h".repeat(64), "l".repeat(63)),
        ] {
            let a = Address::parse(s).unwrap();
            assert_eq!(a.to_string(), s);
            assert_eq!(Address::new(a.handle(), a.label()).unwrap(), a);
            let json = serde_json::to_string(&a).unwrap();
            assert_eq!(serde_json::from_str::<Address>(&json).unwrap(), a);
        }
        let a = Address::parse("scout::acme.postal.bot").unwrap();
        assert_eq!((a.handle(), a.label()), ("scout", "acme"));
        assert_eq!(a.host(), "acme.postal.bot");
    }

    #[test]
    fn partner_code_addresses() {
        let a = Address::parse("rae::lab1.xb.postal.bot").unwrap();
        assert_eq!((a.handle(), a.label(), a.code()), ("rae", "lab1", Some("xb")));
        assert_eq!(a.host(), "lab1.xb.postal.bot");
        assert_eq!(a.to_string(), "rae::lab1.xb.postal.bot");
        assert_eq!(Address::with_code("rae", "lab1", "xb").unwrap(), a);
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(json, "\"rae::lab1.xb.postal.bot\"");
        assert_eq!(serde_json::from_str::<Address>(&json).unwrap(), a);
        // The same label with and without a code are different addresses,
        // and both always print in full.
        let plain = Address::parse("rae::lab1.postal.bot").unwrap();
        assert_ne!(plain, a);
        assert_eq!(plain.code(), None);
        assert!(a.to_string().contains(".xb."));
        for s in [
            "rae::lab1.b.postal.bot",          // code too short
            "rae::lab1.x-b.postal.bot",        // hyphen
            "rae::lab1.1b.postal.bot",         // starts with a digit
            "rae::lab1.xB.postal.bot",         // uppercase
            "rae::lab1.www.postal.bot",        // reserved label as code
            "rae::lab1.k5.postal.bot",         // reserved code
            "rae::lab1.postal.postal.bot",     // reserved code
            "rae::a.b.c.postal.bot",           // two levels below the label
            "rae::.xb.postal.bot",             // empty label
            "rae::lab1..postal.bot",           // empty code
            &format!("rae::lab1.{}.postal.bot", "x".repeat(17)),
        ] {
            assert!(Address::parse(s).is_err(), "{s:?}");
        }
        assert!(is_code("xb") && is_code(&"x".repeat(16)) && is_code("ab12"));
        assert!(!is_code("x") && !is_code("cert") && !is_code("k2"));
    }

    #[test]
    fn only_one_spelling() {
        for s in [
            "",
            "scout",
            "scout@acme.postal.bot",
            "scout.acme.postal.bot",
            "Scout::acme.postal.bot",
            "scout::ACME.postal.bot",
            "scout::acme.POSTAL.bot",
            " scout::acme.postal.bot",
            "scout::acme.postal.bot ",
            "scout::acme.postal.bot.",
            "::acme.postal.bot",
            "_s::acme.postal.bot",
            "-s::acme.postal.bot",
            "s c::acme.postal.bot",
            "s::t::acme.postal.bot",
            "scout::acme.k2.dev",
            "scout::acme",
            "scout::postal.bot",
            "scout::.postal.bot",
            "scout::-ab.postal.bot",
            "scout::ab-.postal.bot",
            "scout::a.b.postal.bot",
            "scout::a_b.postal.bot",
            "scout::acmepostal.bot",
            "sc\u{f6}ut::acme.postal.bot",
            &format!("{}::acme.postal.bot", "h".repeat(65)),
            &format!("scout::{}.postal.bot", "l".repeat(64)),
        ] {
            assert!(Address::parse(s).is_err(), "{s:?}");
        }
        assert!(serde_json::from_str::<Address>("\"Scout::acme.postal.bot\"").is_err());
    }

    #[test]
    fn dns_labels_one_to_sixty_three() {
        assert!(is_label("z3"));
        assert!(is_label("ab"));
        assert!(is_label("a"));
        assert!(is_label("a-1"));
        assert!(is_label(&"x".repeat(63)));
        assert!(!is_label(""));
        assert!(!is_label(&"x".repeat(64)));
        assert!(!is_label("123"));
        assert!(!is_label("42"));
        assert!(!is_label("a--b"));
        assert!(!is_label("-ab"));
        assert!(!is_label("ab-"));
        assert!(!is_label("turn-x"));
        assert!(!is_label("a_b"));
        assert!(!is_label("AB"));
        assert!(is_label("www"));
        assert!(!is_claimable_label("www"));
        assert!(!is_claimable_label("acme"));
        assert!(!is_claimable_label("postal"));
        assert!(!is_claimable_label("frp"));
        assert!(!is_claimable_label("cert"));
        for l in [
            "k2", "k5", "kessel", "alakazam", "alakazamlabs", "postal", "admin", "support",
            "security",
        ] {
            assert!(!is_claimable_label(l), "{l}");
        }
        assert!(is_claimable_label("kessel2"));
        assert!(is_claimable_label("abc"));
        // Too short to claim now, but live ones still parse (below).
        assert!(!is_claimable_label("z3"));
        assert!(!is_claimable_label("ab"));
        assert!(Address::parse("scout::demo.postal.bot").is_ok());
        assert!(Address::parse("scout::z3.postal.bot").is_ok());
        assert!(Address::parse("scout::ab.postal.bot").is_ok());
        assert!(Address::parse("scout::acme.postal.bot").is_ok());
        for s in [
            "scout::123.postal.bot",
            "scout::a--b.postal.bot",
            "scout::turn-x.postal.bot",
        ] {
            assert!(Address::parse(s).is_err(), "{s:?}");
        }
    }
}
