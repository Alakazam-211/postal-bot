//! Canonical Postal address: `handle::sub.postal.bot`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Enrolled-server suffix. Live HTTPS always targets `https://<label>.postal.bot`.
const HOST_SUFFIX: &str = ".postal.bot";

/// Canonical Postal address. Display form and map key.
///
/// Example: `scout::acme.postal.bot`
///
/// `parse` ASCII-lowercases handle and host so mixed-case input is one identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PostalAddr {
    handle: String,
    host: String,
}

impl PostalAddr {
    /// Accepts `handle::host`. Rejects `@`, a bare DNS name as the *address*,
    /// and empty handle / empty host.
    ///
    /// Bare `handle` is allowed only when `default_host` is configured.
    pub fn parse(input: &str, default_host: Option<&str>) -> Result<Self, AddrError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(AddrError::EmptyHandle);
        }
        // K2 retired `@` for federation; Postal keeps `::`.
        if input.contains('@') {
            return Err(AddrError::AtSign);
        }

        let (handle, host) = if let Some((handle, host)) = input.split_once("::") {
            if host.contains("::") {
                return Err(AddrError::InvalidHost);
            }
            (handle, host)
        } else if looks_like_nested_dns(input) {
            return Err(AddrError::NestedDns);
        } else {
            match default_host {
                Some(host) => (input, host),
                None => return Err(AddrError::MissingSeparator),
            }
        };

        let handle = parse_handle(handle)?;
        let host = parse_host(host)?;
        Ok(Self { handle, host })
    }

    /// Application identity (`scout`). Not a DNS label.
    pub fn handle(&self) -> &str {
        &self.handle
    }

    /// Enrolled server (`acme.postal.bot`).
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn live_base_url(&self) -> String {
        format!("https://{}", self.host)
    }
}

impl fmt::Display for PostalAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.handle, self.host)
    }
}

impl FromStr for PostalAddr {
    type Err = AddrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s, None)
    }
}

impl Serialize for PostalAddr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PostalAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        // Parse is the only constructor; reject invented keys on load.
        Self::parse(&s, None).map_err(serde::de::Error::custom)
    }
}

/// Why an address string is not a Postal address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrError {
    /// `@` is not a Postal separator.
    AtSign,
    /// Nested DNS used as the address, e.g. `scout.acme.postal.bot`.
    NestedDns,
    /// Missing `::` and no default host configured.
    MissingSeparator,
    EmptyHandle,
    EmptyHost,
    /// Handle is not a single application identity token.
    InvalidHandle,
    /// Host is not `{label}.postal.bot` with a non-blank label.
    InvalidHost,
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AtSign => f.write_str("address uses @; Postal addresses are handle::host"),
            Self::NestedDns => {
                f.write_str("address looks like nested DNS; use handle::sub.postal.bot")
            }
            Self::MissingSeparator => f.write_str("address is missing :: (handle::sub.postal.bot)"),
            Self::EmptyHandle => f.write_str("address has an empty handle"),
            Self::EmptyHost => f.write_str("address has an empty host"),
            Self::InvalidHandle => f.write_str("handle contains invalid characters"),
            Self::InvalidHost => f.write_str("host must be {label}.postal.bot"),
        }
    }
}

impl std::error::Error for AddrError {}

fn looks_like_nested_dns(input: &str) -> bool {
    input.contains('.')
}

fn parse_handle(handle: &str) -> Result<String, AddrError> {
    let handle = handle.trim();
    if handle.is_empty() {
        return Err(AddrError::EmptyHandle);
    }
    let handle = handle.to_ascii_lowercase();
    if !is_handle(&handle) {
        return Err(AddrError::InvalidHandle);
    }
    Ok(handle)
}

fn is_handle(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn parse_host(host: &str) -> Result<String, AddrError> {
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() {
        return Err(AddrError::EmptyHost);
    }
    let Some(label) = host.strip_suffix(HOST_SUFFIX) else {
        return Err(AddrError::InvalidHost);
    };
    // `label` or, for a partner brand, `label.code`. Blank, apex and any
    // deeper nesting stay unroutable.
    let ok = match label.split_once('.') {
        None => is_base_label(label),
        Some((l, code)) => is_base_label(l) && is_brand_code(code),
    };
    if !ok {
        return Err(AddrError::InvalidHost);
    }
    Ok(host)
}

/// Codes no partner brand may take. Same list as `postal_sdk::address`
/// (`RESERVED_CODES` plus its reserved labels).
const RESERVED_BRAND_CODES: &[&str] = &[
    "k2", "k5", "postal", "bot", "dev", "test", "example", "invalid", "local", "localhost",
    "brand", "www", "api", "app", "admin", "dashboard", "account", "billing", "k2c", "connect",
    "mail", "smtp", "send", "rsend", "resend", "bounce", "ns1", "ns2", "status", "help",
    "support", "blog", "docs", "cert", "relay", "edge", "frps", "db", "supabase", "dl", "auth",
    "push", "feedback", "mirror", "postalbot", "frp", "acme", "probe", "cli", "pd", "kessel",
];

/// A partner brand code (`label.code.postal.bot`): 2–16 of `[a-z0-9]`,
/// starting with a letter, not reserved. Same rule as
/// `postal_sdk::address::is_code`; which codes exist is the plane's registry.
#[must_use]
pub fn is_brand_code(code: &str) -> bool {
    let b = code.as_bytes();
    (2..=16).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(|&x| x.is_ascii_lowercase() || x.is_ascii_digit())
        && !RESERVED_BRAND_CODES.contains(&code)
}

/// DNS 1–63 LDH. Same shape as `postal_sdk::address::is_label`: no `--`,
/// not all digits, no `turn-` prefix. Dots stay unroutable (3-label guard).
#[must_use]
pub fn is_base_label(label: &str) -> bool {
    if label.contains('.') {
        return false;
    }
    let b = label.as_bytes();
    if b.is_empty() || b.len() > 63 {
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
    !label.starts_with("turn-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn parse_good_addr() {
        let addr = PostalAddr::parse("scout::acme.postal.bot", None).unwrap();
        assert_eq!(addr.handle(), "scout");
        assert_eq!(addr.host(), "acme.postal.bot");
        assert_eq!(addr.to_string(), "scout::acme.postal.bot");
        assert_eq!(addr.live_base_url(), "https://acme.postal.bot");
    }

    #[test]
    fn parse_canonicalizes_case() {
        let mixed = PostalAddr::parse("Scout::ACME.POSTAL.BOT", None).unwrap();
        let lower = PostalAddr::parse("scout::acme.postal.bot", None).unwrap();
        assert_eq!(mixed.to_string(), "scout::acme.postal.bot");
        assert_eq!(mixed, lower);
        assert_eq!(mixed.live_base_url(), "https://acme.postal.bot");
        let mut set = HashSet::new();
        set.insert(mixed);
        assert!(set.contains(&lower));
    }

    #[test]
    fn reject_at_sign() {
        assert_eq!(
            PostalAddr::parse("scout@acme.postal.bot", None).unwrap_err(),
            AddrError::AtSign
        );
        assert_eq!(
            PostalAddr::parse("scout::acme@postal.bot", None).unwrap_err(),
            AddrError::AtSign
        );
    }

    #[test]
    fn reject_missing_separator() {
        assert_eq!(
            PostalAddr::parse("scout", None).unwrap_err(),
            AddrError::MissingSeparator
        );
    }

    #[test]
    fn reject_empty_handle() {
        assert_eq!(
            PostalAddr::parse("::acme.postal.bot", None).unwrap_err(),
            AddrError::EmptyHandle
        );
        assert_eq!(
            PostalAddr::parse("  ::acme.postal.bot", None).unwrap_err(),
            AddrError::EmptyHandle
        );
    }

    #[test]
    fn reject_nested_dns_as_address() {
        assert_eq!(
            PostalAddr::parse("scout.acme.postal.bot", None).unwrap_err(),
            AddrError::NestedDns
        );
        // Still not a handle, even if a default host is set.
        assert_eq!(
            PostalAddr::parse("scout.acme.postal.bot", Some("acme.postal.bot")).unwrap_err(),
            AddrError::NestedDns
        );
    }

    #[test]
    fn bare_handle_uses_default_host() {
        let addr = PostalAddr::parse("scout", Some("acme.postal.bot")).unwrap();
        assert_eq!(addr.to_string(), "scout::acme.postal.bot");
    }

    #[test]
    fn reject_blank_and_apex_host() {
        assert_eq!(
            PostalAddr::parse("scout::", None).unwrap_err(),
            AddrError::EmptyHost
        );
        assert_eq!(
            PostalAddr::parse("scout::.postal.bot", None).unwrap_err(),
            AddrError::InvalidHost
        );
        assert_eq!(
            PostalAddr::parse("scout::postal.bot", None).unwrap_err(),
            AddrError::InvalidHost
        );
        assert_eq!(
            PostalAddr::parse("scout::foo.acme.postal.bot", None).unwrap_err(),
            AddrError::InvalidHost
        );
    }

    #[test]
    fn brand_code_rule_matches_the_sdk_exactly() {
        use postal_sdk::address::{is_code, RESERVED_CODES, RESERVED_LABELS};
        // Every name either list reserves, plus each list here, must agree.
        let mut names: Vec<String> = RESERVED_CODES
            .iter()
            .chain(RESERVED_LABELS.iter())
            .chain(RESERVED_BRAND_CODES.iter())
            .map(|s| s.to_string())
            .collect();
        names.extend(["xb", "zz9", "ab12", "x", "1b", "x-b", "Xb"].map(String::from));
        names.push("x".repeat(16));
        names.push("x".repeat(17));
        for n in &names {
            assert_eq!(is_brand_code(n), is_code(n), "{n}");
        }
        // And the explicit lists cover the same code-shaped names.
        for n in RESERVED_BRAND_CODES {
            assert!(!is_code(n), "p5-core reserves {n}, the SDK doesn't");
        }
    }

    #[test]
    fn partner_brand_hosts_parse_in_full() {
        let a = PostalAddr::parse("rae::lab1.xb.postal.bot", None).unwrap();
        assert_eq!(a.host(), "lab1.xb.postal.bot");
        assert_eq!(a.to_string(), "rae::lab1.xb.postal.bot");
        assert_eq!(a.live_base_url(), "https://lab1.xb.postal.bot");
        // The same label with and without a code are different peers.
        assert_ne!(a, PostalAddr::parse("rae::lab1.postal.bot", None).unwrap());
        for bad in [
            "rae::lab1.b.postal.bot",      // code too short
            "rae::lab1.x-b.postal.bot",    // hyphen
            "rae::lab1.1b.postal.bot",     // digit first
            "rae::lab1.www.postal.bot",    // reserved
            "rae::lab1.k5.postal.bot",     // reserved
            "rae::a.b.cd.postal.bot",      // two levels below the label
            "rae::.xb.postal.bot",
        ] {
            assert_eq!(PostalAddr::parse(bad, None).unwrap_err(), AddrError::InvalidHost, "{bad}");
        }
    }

    #[test]
    fn from_str_matches_parse() {
        let addr: PostalAddr = "scout::acme.postal.bot".parse().unwrap();
        assert_eq!(addr.handle(), "scout");
        assert!("scout".parse::<PostalAddr>().is_err());
    }

    #[test]
    fn reject_invalid_handle_and_host_shapes() {
        let cases = [
            ("scout::123.postal.bot", AddrError::InvalidHost),
            ("scout::a--b.postal.bot", AddrError::InvalidHost),
            ("scout::turn-x.postal.bot", AddrError::InvalidHost),
            ("scout::acme.k2.dev", AddrError::InvalidHost),
            ("scout!::acme.postal.bot", AddrError::InvalidHandle),
            ("bad.handle::acme.postal.bot", AddrError::InvalidHandle),
            ("scout::-acme.postal.bot", AddrError::InvalidHost),
            ("scout::acme-.postal.bot", AddrError::InvalidHost),
        ];
        for (input, err) in cases {
            assert_eq!(PostalAddr::parse(input, None).unwrap_err(), err, "{input}");
        }
    }

    #[test]
    fn accept_short_dns_labels() {
        for host in ["z3.postal.bot", "ab.postal.bot", "a.postal.bot"] {
            let addr = PostalAddr::parse(&format!("scout::{host}"), None).unwrap();
            assert_eq!(addr.host(), host);
            assert_eq!(addr.to_string(), format!("scout::{host}"));
            assert_eq!(addr.live_base_url(), format!("https://{host}"));
        }
        assert!(is_base_label("z3"));
        assert!(is_base_label("www"));
        assert!(!is_base_label("123"));
        assert!(!is_base_label("a--b"));
        assert!(!is_base_label("turn-x"));
    }

    #[test]
    fn serde_is_display_string() {
        let addr = PostalAddr::parse("Scout::ACME.POSTAL.BOT", None).unwrap();
        let json = serde_json::to_string(&addr).unwrap();
        assert_eq!(json, "\"scout::acme.postal.bot\"");
        let back: PostalAddr = serde_json::from_str(&json).unwrap();
        assert_eq!(back, addr);
        assert!(serde_json::from_str::<PostalAddr>("\"scout@acme.postal.bot\"").is_err());
    }
}
