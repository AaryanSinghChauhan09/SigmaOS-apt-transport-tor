//! SigmaOS-apt-transport-tor — Tor/onion acquisition method for APT.
//!
//! SigmaOS-native component's `apt-transport-tor`: lets apt fetch packages over
//! Tor via `.onion` mirrors or a Tor socks proxy. This crate models the
//! transport — recognising `tor://`/`.onion` sources, validating v3 onion
//! addresses (56-char base32 `.onion`), and reporting the method descriptor
//! (proxy required, no direct connections).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Errors raised by this component.
#[derive(Debug, thiserror::Error)]
pub enum ComponentError {
    /// The onion address was not a valid v3 `.onion` name.
    #[error("invalid onion address: {0}")]
    InvalidOnion(String),
    /// The URI was not a tor/onion source.
    #[error("not a tor source: {0}")]
    NotTor(String),
}

/// Result alias for component operations.
pub type ComponentResult<T> = Result<T, ComponentError>;

/// A parsed Tor/onion source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorSource {
    /// The `.onion` hostname (lowercase, no port).
    pub onion: String,
    /// Whether this is a v3 (56-char) onion address.
    pub is_v3: bool,
    /// Port (default 80 for http-over-tor, 443 for https).
    pub port: u16,
    /// Path component.
    pub path: String,
    /// Whether TLS is used (https over tor).
    pub tls: bool,
}

/// The Tor transport method descriptor.
#[derive(Debug, Clone, Copy)]
pub struct TorMethod;

impl TorMethod {
    /// Acquisition-method schemes this transport registers with apt.
    /// Real apt-transport-tor provides `tor+http`, `tor+https`, `tor+socks5h`
    /// (and deprecated `tor+ftp`); `tor://` is the shorthand handled by `parse`.
    pub const SCHEMES: &'static [&'static str] =
        &["tor+http", "tor+https", "tor+socks5h", "tor+ftp", "tor"];
    /// Whether a Tor proxy is required (always).
    pub const REQUIRES_PROXY: bool = true;
    /// v3 onion address length (base32, no dot).
    pub const V3_LEN: usize = 56;
    /// Default Tor SOCKS port when nothing is configured.
    pub const DEFAULT_SOCKS_PORT: u16 = 9050;

    /// Whether `host` looks like an onion address (`.onion` suffix).
    pub fn is_onion_host(host: &str) -> bool {
        host.to_ascii_lowercase().ends_with(".onion")
    }

    /// Validate a v3 onion address body (the part before `.onion`).
    /// v3 onions are 56 chars of base32 (a-z2-7).
    pub fn valid_v3_onion(body: &str) -> bool {
        body.len() == Self::V3_LEN && body.chars().all(|c| matches!(c, 'a'..='z' | '2'..='7'))
    }

    /// Parse a `tor://onion.address[:port]/path` or `http(s)://*.onion/...` URI.
    pub fn parse(uri: &str) -> ComponentResult<TorSource> {
        let uri = uri.trim();
        // Determine scheme.
        let (tls, rest) = if let Some(r) = uri.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = uri.strip_prefix("http://") {
            (false, r)
        } else if let Some(r) = uri.strip_prefix("tor://") {
            (false, r)
        } else {
            return Err(ComponentError::NotTor(uri.to_string()));
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (hostport, _userinfo) = match authority.rsplit_once('@') {
            Some((u, h)) => (h, Some(u)),
            None => (authority, None),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (
                h.to_string(),
                p.parse().unwrap_or(if tls { 443 } else { 80 }),
            ),
            _ => (hostport.to_string(), if tls { 443 } else { 80 }),
        };
        let host = host.to_ascii_lowercase();
        if !Self::is_onion_host(&host) {
            return Err(ComponentError::InvalidOnion(host));
        }
        let body = host.trim_end_matches(".onion");
        let is_v3 = Self::valid_v3_onion(body);
        Ok(TorSource {
            onion: host,
            is_v3,
            port,
            path: path.to_string(),
            tls,
        })
    }

    /// Parse a `tor+<scheme>://` acquisition-method URI, e.g.
    /// `tor+https://duck…onion/debian`. The inner scheme selects TLS.
    /// Returns `None` if `uri` is not a `tor+*` method URI.
    pub fn parse_method(uri: &str) -> ComponentResult<Option<TorSource>> {
        let Some(rest) = uri
            .strip_prefix("tor+")
            .or_else(|| uri.strip_prefix("tor:"))
        else {
            return Ok(None);
        };
        let rest = rest.strip_prefix("//").unwrap_or(rest);
        let (scheme, inner) = match rest.split_once("://") {
            Some((s, i)) => (s, i),
            // `tor+socks5h:host` style without //
            None => {
                if let Some((s, i)) = rest.split_once(':') {
                    (s, i)
                } else {
                    return Err(ComponentError::NotTor(uri.to_string()));
                }
            }
        };
        let tls = scheme == "https";
        let fake = format!("{}://{}", if tls { "https" } else { "http" }, inner);
        Ok(Some(Self::parse(&fake)?))
    }

    /// SOCKS proxy URL apt-transport-tor connects to, from config.
    pub fn proxy_url(cfg: &TorConfig) -> String {
        format!("socks5h://{}:{}", cfg.socks_host, cfg.socks_port)
    }

    /// Stream-isolation key for a fetch: real apt-transport-tor isolates
    /// Tor circuits per (method, host) so different origins don't share
    /// circuits. Returns a stable non-secret tag.
    pub fn stream_tag(source: &TorSource) -> String {
        format!(
            "{}|{}",
            if source.tls { "https" } else { "http" },
            source.onion
        )
    }
}

/// Tor transport configuration.
///
/// Real apt-transport-tor reads `Acquire::tor::proxy` from apt config and the
/// SOCKS port from the Tor daemon's torrc (`SocksPort`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorConfig {
    /// SOCKS5 host the Tor daemon listens on.
    pub socks_host: String,
    /// SOCKS5 port (default 9050; often 9150 for Tor Browser's tor).
    pub socks_port: u16,
    /// Whether remote DNS resolution is used (`socks5h` vs `socks5`).
    /// Real apt-transport-tor always uses `socks5h` so .onion names resolve
    /// inside Tor.
    pub remote_dns: bool,
}

impl Default for TorConfig {
    fn default() -> Self {
        Self {
            socks_host: "127.0.0.1".to_string(),
            socks_port: TorMethod::DEFAULT_SOCKS_PORT,
            remote_dns: true,
        }
    }
}

impl TorConfig {
    /// Extract `Acquire::tor::proxy` (and friends) from apt config text.
    /// Recognises `Acquire::tor::proxy "..."` and `Acquire::tor::socks-port`.
    pub fn from_apt_config(text: &str) -> Self {
        let mut cfg = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line
                .strip_prefix("Acquire::tor::proxy")
                .map(|r| r.trim().trim_end_matches(';').trim().trim_matches('"'))
                .filter(|v| !v.is_empty())
            {
                // Accept socks5h://host:port, host:port, or bare host.
                let v = v
                    .strip_prefix("socks5h://")
                    .or_else(|| v.strip_prefix("socks5://"))
                    .or_else(|| v.strip_prefix("socks://"))
                    .unwrap_or(v);
                if let Some((h, p)) = v.rsplit_once(':') {
                    if let Ok(port) = p.parse::<u16>() {
                        cfg.socks_host = h.to_string();
                        cfg.socks_port = port;
                    } else {
                        cfg.socks_host = v.to_string();
                    }
                } else {
                    cfg.socks_host = v.to_string();
                }
            }
            if let Some(v) = line.strip_prefix("Acquire::tor::socks-port").and_then(|r| {
                r.trim()
                    .trim_end_matches(';')
                    .trim()
                    .trim_matches('"')
                    .parse::<u16>()
                    .ok()
            }) {
                cfg.socks_port = v;
            }
        }
        cfg
    }

    /// Extract `SocksPort` from torrc text. Handles `SocksPort 9050`,
    /// `SocksPort 127.0.0.1:9050`, and `SocksPort auto`.
    pub fn from_torrc(text: &str) -> Option<Self> {
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("SocksPort") {
                let rest = rest.trim();
                if rest == "auto" {
                    continue;
                }
                // forms: PORT | addr:PORT
                if let Some((addr, port)) = rest.rsplit_once(':') {
                    if let Ok(p) = port.parse::<u16>() {
                        return Some(Self {
                            socks_host: addr.to_string(),
                            socks_port: p,
                            remote_dns: true,
                        });
                    }
                } else if let Ok(p) = rest.parse::<u16>() {
                    return Some(Self {
                        socks_port: p,
                        ..Self::default()
                    });
                }
            }
        }
        None
    }

    /// Merge torrc config over apt config (torrc wins when present, since it
    /// reflects the actually-running daemon).
    pub fn resolve(apt_text: &str, torrc_text: Option<&str>) -> Self {
        let mut cfg = Self::from_apt_config(apt_text);
        if let Some(t) = torrc_text.and_then(Self::from_torrc) {
            cfg.socks_host = t.socks_host;
            cfg.socks_port = t.socks_port;
        }
        cfg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V3: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

    #[test]
    fn recognizes_onion_host() {
        assert!(TorMethod::is_onion_host("x.onion"));
        assert!(TorMethod::is_onion_host("A.ONION"));
        assert!(!TorMethod::is_onion_host("example.com"));
    }

    #[test]
    fn v3_validation() {
        assert!(TorMethod::valid_v3_onion(V3.trim_end_matches(".onion")));
        assert!(!TorMethod::valid_v3_onion("short"));
        assert!(!TorMethod::valid_v3_onion(&"a".repeat(55)));
        assert!(!TorMethod::valid_v3_onion(&format!("{}0", "a".repeat(55)))); // 0 not in base32
    }

    #[test]
    fn parses_tor_uri() {
        let s = TorMethod::parse(&format!("tor://{}/debian", V3)).unwrap();
        assert_eq!(s.onion, V3);
        assert!(!s.tls);
        assert_eq!(s.port, 80);
        assert_eq!(s.path, "/debian");
        assert!(s.is_v3);
    }

    #[test]
    fn parses_https_onion() {
        let s = TorMethod::parse(&format!("https://{}:8443/x", V3)).unwrap();
        assert!(s.tls);
        assert_eq!(s.port, 8443);
    }

    #[test]
    fn rejects_non_onion() {
        assert!(matches!(
            TorMethod::parse("https://example.com/x"),
            Err(ComponentError::InvalidOnion(_))
        ));
        assert!(matches!(
            TorMethod::parse("ftp://x.onion/"),
            Err(ComponentError::NotTor(_))
        ));
    }

    #[test]
    fn parses_tor_plus_method() {
        let s = TorMethod::parse_method(&format!("tor+https://{}/pool", V3))
            .unwrap()
            .unwrap();
        assert!(s.tls);
        assert_eq!(s.onion, V3);
        assert_eq!(s.path, "/pool");

        let s = TorMethod::parse_method(&format!("tor+http://{}:8080/dists", V3))
            .unwrap()
            .unwrap();
        assert!(!s.tls);
        assert_eq!(s.port, 8080);

        assert!(TorMethod::parse_method("https://example.com/x")
            .unwrap()
            .is_none());
        assert!(matches!(
            TorMethod::parse_method("tor+http://example.com/x"),
            Err(ComponentError::InvalidOnion(_))
        ));
    }

    #[test]
    fn apt_config_proxy_parsing() {
        let cfg = TorConfig::from_apt_config("Acquire::tor::proxy \"socks5h://127.0.0.1:9150\";\n");
        assert_eq!(cfg.socks_host, "127.0.0.1");
        assert_eq!(cfg.socks_port, 9150);
        assert_eq!(TorMethod::proxy_url(&cfg), "socks5h://127.0.0.1:9150");

        let cfg = TorConfig::from_apt_config("Acquire::tor::proxy \"proxy.internal:1080\";");
        assert_eq!(cfg.socks_host, "proxy.internal");
        assert_eq!(cfg.socks_port, 1080);

        // socks-port knob overrides proxy-derived port
        let cfg = TorConfig::from_apt_config(
            "Acquire::tor::proxy \"socks5h://h:1\";\nAcquire::tor::socks-port \"9051\";\n",
        );
        assert_eq!(cfg.socks_port, 9051);
    }

    #[test]
    fn torrc_socks_port_parsing() {
        let cfg =
            TorConfig::from_torrc("# comment\nSocksPort 9050\nSocksPort 127.0.0.1:9150\n").unwrap();
        // first SocksPort wins (real tor uses the first listener)
        assert_eq!(cfg.socks_port, 9050);

        let cfg =
            TorConfig::from_torrc("SocksPort 10.0.0.2:1080\nDataDirectory /var/lib/tor\n").unwrap();
        assert_eq!(cfg.socks_host, "10.0.0.2");
        assert_eq!(cfg.socks_port, 1080);

        assert!(TorConfig::from_torrc("SocksPort auto\n# SocksPort 1\n").is_none());
        assert!(TorConfig::from_torrc("DataDirectory /x\n").is_none());
    }

    #[test]
    fn resolve_prefers_torrc() {
        let cfg = TorConfig::resolve(
            "Acquire::tor::proxy \"socks5h://127.0.0.1:9150\";",
            Some("SocksPort 9050\n"),
        );
        assert_eq!(cfg.socks_port, 9050);

        // no torrc → apt config stands
        let cfg = TorConfig::resolve("Acquire::tor::proxy \"socks5h://127.0.0.1:9150\";", None);
        assert_eq!(cfg.socks_port, 9150);
    }

    #[test]
    fn stream_tag_isolates_origins() {
        let a = TorMethod::parse(&format!("tor://{}/a", V3)).unwrap();
        let b = TorMethod::parse(&format!("https://{}:443/b", V3)).unwrap();
        assert_ne!(TorMethod::stream_tag(&a), TorMethod::stream_tag(&b));
        assert_eq!(
            TorMethod::stream_tag(&a),
            TorMethod::stream_tag(&TorMethod::parse(&format!("tor://{}/other", V3)).unwrap())
        );
    }
}
