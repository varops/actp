//! The one crypto provider behind every ACTP TLS connection: the relay's
//! WSS, the end-to-end TLS between a caller and a machine ([`crate::e2e`]),
//! the server's HTTPS, the server's and client's connections out, and the
//! relay's issuer.
//!
//! It is aws-lc-rs, and its key exchange follows one setting,
//! `ACROPOLIS_TLS_KEX` ([`SETTING`]), read once per process:
//!
//! - `pq-only`: the hybrid post-quantum X25519MLKEM768 only, over TLS 1.3
//!   only, with AES-256-GCM or ChaCha20-Poly1305. A peer without it fails
//!   the handshake, and the error says so.
//! - `prefer-pq`: X25519MLKEM768 first, the classical groups (X25519, P-256,
//!   P-384) and TLS 1.2 as fallback: the escape hatch for a peer that
//!   cannot do post-quantum key exchange.
//!
//! Set, it applies to every hop. Unset (or empty), every hop is `pq-only`
//! ([`Hop`]), the edge included: the relay's and the server's own
//! listeners, a bridge's direct server URL and the issuer.
//!
//! Any other value refuses to start ([`init`]).
//!
//! Certificates are a separate matter: device, caller, CA and relay
//! certificates must be ML-DSA by default ([`crate::pki`]; docs/relay.md,
//! "Certificates and ML-DSA").

use std::error::Error as StdError;
use std::fmt;
use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{
    AlertDescription, CipherSuite, NamedGroup, PeerIncompatible, ProtocolVersion,
    SupportedCipherSuite,
};

/// The setting, in the environment, that picks the key exchange policy.
pub const SETTING: &str = "ACROPOLIS_TLS_KEX";

/// Which key exchange a TLS connection may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KexPolicy {
    /// X25519MLKEM768 only, over TLS 1.3 only.
    PqOnly,
    /// X25519MLKEM768 first, then the classical groups; TLS 1.2 allowed
    /// where a configuration allows it.
    PreferPq,
}

/// Which kind of hop a TLS configuration is for. Both are `pq-only` while
/// the setting is unset; the kinds stay apart for logs and checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hop {
    /// ACTP at both ends: machines and callers to the relay (WSS, the
    /// management API, key continuity), and the end-to-end TLS between a
    /// caller and a machine. The relay terminates TLS itself, so no proxy
    /// of someone else's sits in between. Unset: `pq-only`.
    Actp,
    /// The other end may be someone else's: the relay's and the server's
    /// own listeners (admin curl, health checks, a customer's TLS proxy),
    /// a bridge's direct server URL, and the issuer. Unset: `pq-only`; a
    /// peer without ML-KEM needs `prefer-pq`.
    Edge,
}

impl Hop {
    /// The policy of this hop while the setting is unset.
    pub fn default_policy(self) -> KexPolicy {
        match self {
            Hop::Actp | Hop::Edge => KexPolicy::PqOnly,
        }
    }
}

impl KexPolicy {
    /// The setting's value for this policy.
    pub fn as_str(self) -> &'static str {
        match self {
            KexPolicy::PqOnly => "pq-only",
            KexPolicy::PreferPq => "prefer-pq",
        }
    }

    /// The policy from the setting's value: `None` when it is unset or
    /// empty (each hop then has its own default). Anything unknown is
    /// refused, never read as a default.
    pub fn parse(value: Option<&str>) -> Result<Option<KexPolicy>, String> {
        match value {
            None | Some("") => Ok(None),
            Some("pq-only") => Ok(Some(KexPolicy::PqOnly)),
            Some("prefer-pq") => Ok(Some(KexPolicy::PreferPq)),
            Some(other) => Err(unknown(Some(other))),
        }
    }

    fn from_env() -> Result<Option<KexPolicy>, String> {
        match std::env::var(SETTING) {
            Ok(v) => KexPolicy::parse(Some(&v)),
            Err(std::env::VarError::NotPresent) => KexPolicy::parse(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(unknown(None)),
        }
    }
}

/// The refusal of an unknown value, worded exactly as the Go build words
/// it: the value is quoted only when it is plain printable ASCII without
/// quotes or backslashes (at most 64 characters), so both builds print the
/// same bytes.
fn unknown(value: Option<&str>) -> String {
    let fix = "use pq-only or prefer-pq, or leave it unset";
    match value {
        Some(v)
            if v.len() <= 64
                && v.bytes()
                    .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\') =>
        {
            format!("{SETTING}=\"{v}\" is not a known value: {fix}")
        }
        _ => format!("{SETTING} holds an unknown value: {fix}"),
    }
}

impl fmt::Display for KexPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

static SET: OnceLock<Result<Option<KexPolicy>, String>> = OnceLock::new();

/// The setting, read from the environment the first time: `None` when it
/// is unset.
pub fn configured() -> Result<Option<KexPolicy>, String> {
    SET.get_or_init(KexPolicy::from_env).clone()
}

/// The policy for `hop` under `configured`: the setting when it is set,
/// the hop's default otherwise.
pub fn effective(configured: Option<KexPolicy>, hop: Hop) -> KexPolicy {
    configured.unwrap_or(hop.default_policy())
}

/// The process's policy for `hop`.
pub fn policy(hop: Hop) -> Result<KexPolicy, String> {
    Ok(effective(configured()?, hop))
}

/// What the setting means for each kind of hop, in one line.
pub fn summary(configured: Option<KexPolicy>) -> String {
    match configured {
        Some(p) => format!("{SETTING}={p} (every hop)"),
        None if Hop::Actp.default_policy() == Hop::Edge.default_policy() => {
            format!(
                "{SETTING} unset: {} (every hop)",
                Hop::Actp.default_policy()
            )
        }
        None => format!(
            "{SETTING} unset: {} between ACTP programs, {} at the edge",
            Hop::Actp.default_policy(),
            Hop::Edge.default_policy()
        ),
    }
}

/// Reads the setting at startup and logs the policy of each kind of hop
/// once (`tls.policy`). A program refuses to start when this fails: the
/// error names the setting and the allowed values.
pub fn init() -> Result<(), String> {
    let set = configured()?;
    tracing::info!(
        setting = SETTING,
        set = set.map_or("unset", KexPolicy::as_str),
        actp = effective(set, Hop::Actp).as_str(),
        edge = effective(set, Hop::Edge).as_str(),
        "tls.policy"
    );
    Ok(())
}

/// The crypto provider for a rustls configuration of the kind `hop`.
///
/// # Panics
///
/// When the setting holds an unknown value. Programs call [`init`] first
/// and refuse to start instead.
pub fn provider(hop: Hop) -> Arc<CryptoProvider> {
    match policy(hop) {
        Ok(p) => provider_for(p),
        Err(e) => panic!("{e}"),
    }
}

/// The crypto provider under `policy`.
///
/// For `pq-only` the provider itself holds only X25519MLKEM768 and only the
/// TLS 1.3 cipher suites with 256-bit keys (AES-256-GCM, ChaCha20-Poly1305),
/// so every configuration built from it (even one that also enables TLS
/// 1.2) offers and accepts nothing else.
pub fn provider_for(policy: KexPolicy) -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    if policy == KexPolicy::PqOnly {
        p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        // AES-128 drops to 64-bit security against Grover's algorithm.
        p.cipher_suites.retain(|s| {
            matches!(s, SupportedCipherSuite::Tls13(_))
                && s.suite() != CipherSuite::TLS13_AES_128_GCM_SHA256
        });
    }
    Arc::new(p)
}

/// `err`, from a handshake on a `hop`, as text, with the setting named when
/// it failed because the peer had no post-quantum key exchange (or no TLS
/// 1.3) under `pq-only`.
pub fn describe(hop: Hop, err: &(dyn StdError + 'static)) -> String {
    match policy(hop).ok().and_then(|p| hint(p, err)) {
        Some(h) => format!("{err}: {h}"),
        None => err.to_string(),
    }
}

/// Why a handshake failed under `policy`, naming the setting, when it looks
/// like the peer cannot do what `pq-only` requires; `None` otherwise.
pub fn hint(policy: KexPolicy, err: &(dyn StdError + 'static)) -> Option<String> {
    if policy != KexPolicy::PqOnly {
        return None;
    }
    let fix = format!(
        "{SETTING}=pq-only accepts only X25519MLKEM768 over TLS 1.3; if this peer, or TLS inspection on the network, cannot do that, set {SETTING}=prefer-pq"
    );
    match find_rustls(err)? {
        rustls::Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon) => {
            Some(format!("peer offered no post-quantum key exchange ({fix})"))
        }
        rustls::Error::PeerIncompatible(
            PeerIncompatible::SupportedVersionsExtensionRequired
            | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
            | PeerIncompatible::ServerDoesNotSupportTls12Or13,
        ) => Some(format!("peer offered no TLS 1.3 ({fix})")),
        // What a server without X25519MLKEM768 (or without TLS 1.3) answers
        // a ClientHello offering nothing else.
        rustls::Error::AlertReceived(
            AlertDescription::HandshakeFailure
            | AlertDescription::ProtocolVersion
            | AlertDescription::InsufficientSecurity,
        ) => Some(format!(
            "the peer refused the handshake, most likely because it has no post-quantum key exchange ({fix})"
        )),
        _ => None,
    }
}

/// The rustls error behind `err`, looking through `io::Error` wrappers
/// (whose `source` skips the wrapped error) and the source chain.
fn find_rustls<'a>(mut err: &'a (dyn StdError + 'static)) -> Option<&'a rustls::Error> {
    loop {
        if let Some(r) = err.downcast_ref::<rustls::Error>() {
            return Some(r);
        }
        if let Some(inner) = err.downcast_ref::<io::Error>().and_then(|e| e.get_ref()) {
            err = inner;
            continue;
        }
        err = err.source()?;
    }
}

/// Whether `host` (a name, or an address with or without brackets) is
/// loopback: `localhost`, 127.0.0.0/8 or ::1.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// `url` without a user name or password, for messages.
fn shown(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let (authority, tail) = rest.split_at(end);
            let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            format!("{scheme}://{host}{tail}")
        }
        None => url.to_string(),
    }
}

/// The host of a URL's authority (brackets kept for IPv6), if it has one.
fn url_host(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if hostport.starts_with('[') {
        return hostport.find(']').map(|i| &hostport[..=i]);
    }
    Some(hostport.rsplit_once(':').map_or(hostport, |(h, _)| h))
}

/// Whether a configured `url` may be used under `policy`. A plain `http://`
/// or `ws://` URL to a host that is not loopback is refused under
/// `pq-only` (the error names the setting and the URL) and allowed with a
/// warning under `prefer-pq` (`Ok(Some(warning))`). Anything else is
/// `Ok(None)`: TLS URLs follow the key exchange policy, and loopback never
/// leaves the machine.
pub fn plain_url(policy: KexPolicy, url: &str) -> Result<Option<String>, String> {
    let scheme = url.split_once("://").map(|(s, _)| s.to_ascii_lowercase());
    if !matches!(scheme.as_deref(), Some("http" | "ws")) {
        return Ok(None);
    }
    if url_host(url).is_some_and(is_loopback_host) {
        return Ok(None);
    }
    let u = shown(url);
    match policy {
        KexPolicy::PqOnly => Err(format!(
            "{SETTING}=pq-only refuses {u}: plain HTTP to a host that is not loopback has no key exchange at all; use https:// (or wss://), or set {SETTING}=prefer-pq"
        )),
        KexPolicy::PreferPq => Ok(Some(format!(
            "{u} is plain HTTP to a host that is not loopback: nothing on it is encrypted"
        ))),
    }
}

/// An upstream a service is configured to reach, for [`check`].
pub enum Upstream {
    /// Reached over TLS with the configuration the service ships.
    Tls {
        /// What it is, such as `relay` or `issuer`.
        what: String,
        /// Which kind of hop, for its policy.
        hop: Hop,
        host: String,
        port: u16,
        config: Arc<rustls::ClientConfig>,
    },
    /// Reached over plain HTTP: listed so it stays visible.
    PlainHttp {
        what: String,
        hop: Hop,
        host: String,
        port: u16,
    },
}

/// What one handshake agreed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    pub version: Option<ProtocolVersion>,
    pub group: Option<NamedGroup>,
}

/// Opens one TLS handshake to `host:port` with `config`, then closes it
/// without sending anything else; a failure is explained under `policy`.
/// Blocking. `timeout` bounds the connect
/// and each read and write, not the name lookup, which takes as long as
/// the system resolver does.
pub fn handshake(
    host: &str,
    port: u16,
    config: Arc<rustls::ClientConfig>,
    policy: KexPolicy,
    timeout: Duration,
) -> Result<Negotiated, String> {
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolving {host}: {e}"))?
        .collect();
    let mut last = format!("{host} resolved to no address");
    let mut tcp = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, timeout) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last = format!("connecting to {a}: {e}"),
        }
    }
    let mut tcp = tcp.ok_or(last)?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let mut conn = rustls::ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut tcp) {
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                return Err(format!("the handshake timed out after {timeout:?}"));
            }
            return Err(match hint(policy, &e) {
                Some(h) => format!("{e}: {h}"),
                None => e.to_string(),
            });
        }
    }
    let got = Negotiated {
        version: conn.protocol_version(),
        group: conn.negotiated_key_exchange_group().map(|g| g.name()),
    };
    conn.send_close_notify();
    let _ = conn.complete_io(&mut tcp);
    Ok(got)
}

/// One handshake per TLS upstream, one line per upstream on `out`: what,
/// host, TLS version, key exchange group, and OK or FAIL under the policy
/// of its hop when the setting is `configured`. Returns whether every
/// upstream passed.
pub fn check(
    configured: Option<KexPolicy>,
    upstreams: &[Upstream],
    out: &mut dyn Write,
) -> io::Result<bool> {
    writeln!(out, "{}", summary(configured))?;
    if upstreams.is_empty() {
        writeln!(out, "no TLS upstreams configured")?;
    }
    let mut all_ok = true;
    for u in upstreams {
        match u {
            Upstream::PlainHttp {
                what,
                hop,
                host,
                port,
            } => {
                let url = format!("http://{host}:{port}");
                match plain_url(effective(configured, *hop), &url) {
                    Ok(None) => writeln!(out, "{what}\t{host}:{port}\tplain http (no TLS)")?,
                    Ok(Some(warning)) => writeln!(
                        out,
                        "{what}\t{host}:{port}\tplain http (no TLS)\tWARN\t{warning}"
                    )?,
                    Err(e) => {
                        all_ok = false;
                        writeln!(out, "{what}\t{host}:{port}\tplain http (no TLS)\tFAIL\t{e}")?;
                    }
                }
            }
            Upstream::Tls {
                what,
                hop,
                host,
                port,
                config,
            } => {
                let policy = effective(configured, *hop);
                match handshake(host, *port, config.clone(), policy, Duration::from_secs(10)) {
                    Ok(n) => {
                        let ok = passes(policy, n);
                        all_ok &= ok;
                        writeln!(
                            out,
                            "{what}\t{host}:{port}\t{}\t{}\t{}",
                            n.version.map_or("-".into(), |v| format!("{v:?}")),
                            n.group.map_or("-".into(), |g| format!("{g:?}")),
                            if ok { "OK" } else { "FAIL" }
                        )?;
                    }
                    Err(e) => {
                        all_ok = false;
                        writeln!(out, "{what}\t{host}:{port}\t-\t-\tFAIL\t{e}")?;
                    }
                }
            }
        }
    }
    Ok(all_ok)
}

/// Whether a completed handshake meets `policy`.
fn passes(policy: KexPolicy, n: Negotiated) -> bool {
    match policy {
        KexPolicy::PqOnly => {
            n.version == Some(ProtocolVersion::TLSv1_3)
                && n.group == Some(NamedGroup::X25519MLKEM768)
        }
        KexPolicy::PreferPq => n.version.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use rustls::SignatureScheme;

    use super::*;

    #[test]
    fn the_setting_parses_and_refuses_unknown_values() {
        assert_eq!(KexPolicy::parse(None), Ok(None));
        assert_eq!(KexPolicy::parse(Some("")), Ok(None));
        assert_eq!(
            KexPolicy::parse(Some("pq-only")),
            Ok(Some(KexPolicy::PqOnly))
        );
        assert_eq!(
            KexPolicy::parse(Some("prefer-pq")),
            Ok(Some(KexPolicy::PreferPq))
        );
        for bad in ["PQ-ONLY", "pq_only", "classical", " pq-only", "off"] {
            let e = KexPolicy::parse(Some(bad)).unwrap_err();
            assert_eq!(
                e,
                format!(
                    "{SETTING}=\"{bad}\" is not a known value: use pq-only or prefer-pq, or leave it unset"
                )
            );
        }
        // Not quoted when quoting could differ between the builds.
        for bad in ["pq\"only", "p\\q", "péq", "a\tb", &"x".repeat(65)] {
            assert_eq!(
                KexPolicy::parse(Some(bad)).unwrap_err(),
                format!(
                    "{SETTING} holds an unknown value: use pq-only or prefer-pq, or leave it unset"
                )
            );
        }
    }

    #[test]
    fn unset_means_pq_only_on_every_hop() {
        assert_eq!(effective(None, Hop::Actp), KexPolicy::PqOnly);
        assert_eq!(effective(None, Hop::Edge), KexPolicy::PqOnly);
        for p in [KexPolicy::PqOnly, KexPolicy::PreferPq] {
            assert_eq!(effective(Some(p), Hop::Actp), p);
            assert_eq!(effective(Some(p), Hop::Edge), p);
        }
        assert_eq!(
            summary(None),
            "ACROPOLIS_TLS_KEX unset: pq-only (every hop)"
        );
        assert_eq!(
            summary(Some(KexPolicy::PqOnly)),
            "ACROPOLIS_TLS_KEX=pq-only (every hop)"
        );
    }

    #[test]
    fn pq_only_offers_exactly_x25519mlkem768_over_tls13() {
        let p = provider_for(KexPolicy::PqOnly);
        let groups: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
        assert!(!p.cipher_suites.is_empty());
        for s in &p.cipher_suites {
            assert_eq!(s.version().version, ProtocolVersion::TLSv1_3, "{s:?}");
        }
        let suites: Vec<CipherSuite> = p.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(
            suites,
            [
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ]
        );
        // Even a configuration asking for TLS 1.2 gets nothing: TLS 1.2
        // needs a TLS 1.2 cipher suite, and there is none.
        assert!(
            rustls::ClientConfig::builder_with_provider(p.clone())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .is_err()
        );
    }

    #[test]
    fn prefer_pq_is_unchanged() {
        let p = provider_for(KexPolicy::PreferPq);
        let groups: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        let default: Vec<NamedGroup> = rustls::crypto::aws_lc_rs::default_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups, default);
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
        // The classical groups stay, for peers without ML-KEM.
        for g in [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ] {
            assert!(groups.contains(&g), "{g:?} missing from {groups:?}");
        }
        assert!(
            p.cipher_suites
                .iter()
                .any(|s| s.version().version == ProtocolVersion::TLSv1_2)
        );
        assert!(
            p.cipher_suites
                .iter()
                .any(|s| s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256)
        );
    }

    #[test]
    fn the_process_defaults_follow_the_hop() {
        if std::env::var_os(SETTING).is_some() {
            return; // only meaningful without the setting
        }
        assert_eq!(configured(), Ok(None));
        let groups =
            |h| -> Vec<NamedGroup> { provider(h).kx_groups.iter().map(|g| g.name()).collect() };
        assert_eq!(groups(Hop::Actp), [NamedGroup::X25519MLKEM768]);
        assert_eq!(groups(Hop::Edge), [NamedGroup::X25519MLKEM768]);
    }

    #[test]
    fn hints_name_the_setting_only_for_pq_failures() {
        let e = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(AlertDescription::HandshakeFailure),
        );
        let h = hint(KexPolicy::PqOnly, &e).unwrap();
        assert!(
            h.contains("no post-quantum key exchange") && h.contains("prefer-pq"),
            "{h}"
        );
        assert_eq!(hint(KexPolicy::PreferPq, &e), None);
        let e = rustls::Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon);
        let h = hint(KexPolicy::PqOnly, &e).unwrap();
        assert!(
            h.starts_with("peer offered no post-quantum key exchange"),
            "{h}"
        );
        assert!(h.contains(SETTING), "{h}");
        let e = rustls::Error::AlertReceived(AlertDescription::BadCertificate);
        assert_eq!(hint(KexPolicy::PqOnly, &e), None);
        let e = io::Error::other("connection refused");
        assert_eq!(hint(KexPolicy::PqOnly, &e), None);
    }

    #[test]
    fn plain_urls_off_loopback_are_refused_under_pq_only() {
        for url in [
            "http://agents.example.com",
            "ws://10.0.0.5:7860/x",
            "HTTP://box:80",
            "http://user:secret@agents.example.com/path",
            "http://[2001:db8::1]:7860",
        ] {
            let e = plain_url(KexPolicy::PqOnly, url).unwrap_err();
            assert!(e.contains(SETTING) && e.contains("prefer-pq"), "{e}");
            assert!(!e.contains("secret"), "{e}");
            let w = plain_url(KexPolicy::PreferPq, url).unwrap();
            assert!(w.is_some_and(|w| w.contains("plain HTTP")), "{url}");
        }
        let e = plain_url(
            KexPolicy::PqOnly,
            "http://user:secret@agents.example.com/path",
        )
        .unwrap_err();
        assert!(e.contains("http://agents.example.com/path"), "{e}");
        for url in [
            "http://localhost:7860",
            "http://127.0.0.1:7860",
            "ws://127.1.2.3/x",
            "http://[::1]:7860",
            "https://agents.example.com",
            "wss://relay.example.com",
        ] {
            for p in [KexPolicy::PqOnly, KexPolicy::PreferPq] {
                assert_eq!(plain_url(p, url), Ok(None), "{url}");
            }
        }
    }

    #[test]
    fn the_check_fails_plain_http_off_loopback_under_pq_only() {
        let ups = [
            Upstream::PlainHttp {
                what: "issuer".into(),
                hop: Hop::Edge,
                host: "127.0.0.1".into(),
                port: 8080,
            },
            Upstream::PlainHttp {
                what: "issuer".into(),
                hop: Hop::Edge,
                host: "idp.example.com".into(),
                port: 80,
            },
        ];
        let mut out = Vec::new();
        assert!(!check(Some(KexPolicy::PqOnly), &ups, &mut out).unwrap());
        let out = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[1], "issuer\t127.0.0.1:8080\tplain http (no TLS)");
        assert!(
            lines[2].starts_with("issuer\tidp.example.com:80\tplain http (no TLS)\tFAIL\t"),
            "{out}"
        );
        // Unset is pq-only too, at the edge as well; prefer-pq warns.
        let mut out = Vec::new();
        assert!(!check(None, &ups, &mut out).unwrap());
        assert!(String::from_utf8(out).unwrap().contains("\tFAIL\t"));
        let mut out = Vec::new();
        assert!(check(Some(KexPolicy::PreferPq), &ups, &mut out).unwrap());
        assert!(String::from_utf8(out).unwrap().contains("\tWARN\t"));
    }

    #[test]
    fn verifies_every_signature_scheme_ring_did() {
        // The schemes rustls 0.23's ring provider verified, which every
        // device, caller and server certificate in use was checked with.
        let ring = [
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ];
        for policy in [KexPolicy::PqOnly, KexPolicy::PreferPq] {
            let ours = provider_for(policy)
                .signature_verification_algorithms
                .supported_schemes();
            for s in ring {
                assert!(ours.contains(&s), "{s:?} missing from {ours:?}");
            }
        }
    }
}
