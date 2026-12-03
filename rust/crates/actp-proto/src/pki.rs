//! Post-quantum signatures in the private PKI (docs/relay.md): which
//! device, caller and relay certificates are taken.
//!
//! By default (`require_ml_dsa` at the relay and the machine, and a caller
//! without `--allow-classical`) a chain must be ML-DSA throughout:
//! [`not_ml_dsa`] says why one is not. Turned off, for a migration only, a
//! chain must still clear the classical floor ([`FLOOR`], [`below_floor`]).
//! [`check`] applies whichever is in force.

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use x509_parser::prelude::{FromDer, X509Certificate};

/// The ML-DSA algorithm identifiers (FIPS 204, and the IETF LAMPS profile
/// for ML-DSA in X.509), used both for the key in a certificate and for
/// the signature on it.
const ML_DSA: [(&str, &str); 3] = [
    ("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
    ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
    ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
];

/// Names for the classical algorithms a certificate is likely to carry.
const CLASSICAL: [(&str, &str); 12] = [
    ("1.3.101.112", "Ed25519"),
    ("1.3.101.113", "Ed448"),
    ("1.2.840.10045.2.1", "ECDSA"),
    ("1.2.840.10045.4.3.2", "ECDSA with SHA-256"),
    ("1.2.840.10045.4.3.3", "ECDSA with SHA-384"),
    ("1.2.840.10045.4.3.4", "ECDSA with SHA-512"),
    ("1.2.840.113549.1.1.1", "RSA"),
    ("1.2.840.113549.1.1.10", "RSA-PSS"),
    ("1.2.840.113549.1.1.11", "RSA with SHA-256"),
    ("1.2.840.113549.1.1.12", "RSA with SHA-384"),
    ("1.2.840.113549.1.1.13", "RSA with SHA-512"),
    ("1.2.840.113549.1.1.5", "RSA with SHA-1"),
];

fn name(oid: &str) -> String {
    ML_DSA
        .iter()
        .chain(CLASSICAL.iter())
        .find(|(o, _)| *o == oid)
        .map_or_else(|| oid.to_string(), |(_, n)| (*n).to_string())
}

fn is_ml_dsa(oid: &str) -> bool {
    ML_DSA.iter().any(|(o, _)| *o == oid)
}

/// What a chain must clear while ML-DSA is not required.
pub const FLOOR: &str = "ML-DSA, ECDSA P-384 or P-521, or RSA of at least 3072 bits";

const EC_KEY: &str = "1.2.840.10045.2.1";
const RSA_KEYS: [&str; 2] = ["1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"];
const RSA_SIGS: [&str; 4] = [
    "1.2.840.113549.1.1.10",
    "1.2.840.113549.1.1.11",
    "1.2.840.113549.1.1.12",
    "1.2.840.113549.1.1.13",
];
const ECDSA_STRONG_SIGS: [&str; 2] = ["1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4"];
const MIN_RSA_BITS: usize = 3072;
/// The longest DER ECDSA signature a P-256 key can make; a P-384 one is
/// longer with overwhelming probability (both halves would need 15 leading
/// zero bytes).
const MAX_P256_SIG: usize = 72;

/// Why a certificate's key is below [`FLOOR`], if it is.
fn weak_key(x: &X509Certificate<'_>) -> Option<String> {
    let spki = x.public_key();
    let alg = spki.algorithm.algorithm.to_id_string();
    if is_ml_dsa(&alg) {
        return None;
    }
    if alg == EC_KEY {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|o| o.to_id_string());
        return match curve.as_deref() {
            Some("1.3.132.0.34" | "1.3.132.0.35") => None,
            Some("1.2.840.10045.3.1.7") => Some("ECDSA P-256".into()),
            Some(other) => Some(format!("ECDSA on curve {other}")),
            None => Some("ECDSA on an unnamed curve".into()),
        };
    }
    if RSA_KEYS.contains(&alg.as_str()) {
        return match spki.parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(k)) if k.key_size() >= MIN_RSA_BITS => None,
            Ok(x509_parser::public_key::PublicKey::RSA(k)) => {
                Some(format!("RSA of {} bits", k.key_size()))
            }
            _ => Some("RSA that cannot be read".into()),
        };
    }
    Some(name(&alg))
}

/// Why the signature on a certificate is below [`FLOOR`], if it is. The
/// signer's key is not always in the chain (the root's never is), so it is
/// judged by the signature: its algorithm, and its length, which gives the
/// RSA modulus exactly and tells P-256 from larger curves.
fn weak_signature(x: &X509Certificate<'_>) -> Option<String> {
    let alg = x.signature_algorithm.algorithm.to_id_string();
    let len = x.signature_value.data.len();
    if is_ml_dsa(&alg) {
        return None;
    }
    if ECDSA_STRONG_SIGS.contains(&alg.as_str()) {
        if len > MAX_P256_SIG {
            return None;
        }
        return Some(format!("{} by a P-256 key", name(&alg)));
    }
    if RSA_SIGS.contains(&alg.as_str()) {
        if len * 8 >= MIN_RSA_BITS {
            return None;
        }
        return Some(format!("{} by an RSA key of {} bits", name(&alg), len * 8));
    }
    Some(name(&alg))
}

/// Why `chain` (leaf first, then the intermediates as presented) is below
/// the classical floor, or `None` when every key in it, and every signature
/// on it up to the root's, is [`FLOOR`] or stronger.
pub fn below_floor(chain: &[CertificateDer<'_>]) -> Option<String> {
    if chain.is_empty() {
        return Some("no certificate".into());
    }
    for (i, c) in chain.iter().enumerate() {
        let what = which(i);
        let Ok((_, x)) = X509Certificate::from_der(c.as_ref()) else {
            return Some(format!("{what} cannot be read"));
        };
        if let Some(k) = weak_key(&x) {
            return Some(format!(
                "{what}'s key is {k}, below the classical floor ({FLOOR})"
            ));
        }
        if let Some(s) = weak_signature(&x) {
            return Some(format!(
                "{what} is signed with {s} by its CA, below the classical floor ({FLOOR})"
            ));
        }
    }
    None
}

/// Why `chain` is refused: [`not_ml_dsa`] with `require_ml_dsa` on,
/// [`below_floor`] with it off.
pub fn check(chain: &[CertificateDer<'_>], require_ml_dsa: bool) -> Option<String> {
    if require_ml_dsa {
        not_ml_dsa(chain)
    } else {
        below_floor(chain)
    }
}

fn which(i: usize) -> String {
    if i == 0 {
        "the certificate".to_string()
    } else {
        format!("intermediate {i}")
    }
}

/// The algorithm of a certificate's key, by name (`ML-DSA-65`, `ECDSA`,
/// `Ed25519`, `RSA`, or the OID), or `None` when it cannot be read.
pub fn key_algorithm(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, x) = X509Certificate::from_der(cert.as_ref()).ok()?;
    Some(name(&x.public_key().algorithm.algorithm.to_id_string()))
}

/// Why `chain` (leaf first, then the intermediates as presented) is not
/// ML-DSA throughout, or `None` when it is: every key in it is ML-DSA, and
/// every signature on it, the top one by the root included, is ML-DSA. A
/// classical root therefore fails it through the signature it made.
pub fn not_ml_dsa(chain: &[CertificateDer<'_>]) -> Option<String> {
    if chain.is_empty() {
        return Some("no certificate".into());
    }
    for (i, c) in chain.iter().enumerate() {
        let what = which(i);
        let Ok((_, x)) = X509Certificate::from_der(c.as_ref()) else {
            return Some(format!("{what} cannot be read"));
        };
        let key = x.public_key().algorithm.algorithm.to_id_string();
        if !is_ml_dsa(&key) {
            return Some(format!("{what}'s key is {}, not ML-DSA", name(&key)));
        }
        let sig = x.signature_algorithm.algorithm.to_id_string();
        if !is_ml_dsa(&sig) {
            return Some(format!(
                "{what} is signed with {} by its CA, not ML-DSA",
                name(&sig)
            ));
        }
    }
    None
}

/// A certificate refused by [`check`], under the named rule. Its `Debug`
/// is its message too: rustls shows this error with `{:?}`.
pub struct Refused {
    /// Whose certificate: "the machine's device certificate", "the relay's
    /// certificate".
    pub whose: &'static str,
    /// The rule that refused it, naming the setting ([`Rule::name`]).
    pub setting: &'static str,
    /// What fell short ([`check`]).
    pub why: String,
}

/// What a peer certificate must be, and how a refusal names the setting
/// in force: `on` while ML-DSA is required, `off` while only the floor is.
#[derive(Clone, Copy, Debug)]
pub struct Rule {
    pub require_ml_dsa: bool,
    pub on: &'static str,
    pub off: &'static str,
}

impl Rule {
    /// A machine's `require_ml_dsa` (its `relay` section).
    pub fn machine(require_ml_dsa: bool) -> Rule {
        Rule {
            require_ml_dsa,
            on: "require_ml_dsa",
            off: "the classical floor (require_ml_dsa is off)",
        }
    }

    /// A caller's: ML-DSA unless `--allow-classical`.
    pub fn caller(require_ml_dsa: bool) -> Rule {
        Rule {
            require_ml_dsa,
            on: "ML-DSA only (the default; --allow-classical turns it off)",
            off: "the classical floor (--allow-classical)",
        }
    }

    /// The setting as a refusal names it.
    pub fn name(self) -> &'static str {
        if self.require_ml_dsa {
            self.on
        } else {
            self.off
        }
    }

    /// [`check`] under this rule, as a refusal of `whose` certificate.
    pub fn refuse(self, whose: &'static str, chain: &[CertificateDer<'_>]) -> Option<Refused> {
        check(chain, self.require_ml_dsa).map(|why| Refused {
            whose,
            setting: self.name(),
            why,
        })
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is refused under {}: {}",
            self.whose, self.setting, self.why
        )
    }
}

impl std::fmt::Debug for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Refused {}

impl Refused {
    /// As a rustls certificate error.
    pub fn into_rustls(self) -> rustls::Error {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
            Arc::new(self),
        )))
    }
}

/// The usual WebPKI check of the relay's own certificate (against `roots`),
/// and then [`check`] on the chain it presented under `rule`: a machine or
/// a caller refuses a relay certificate that is not ML-DSA throughout, or
/// with ML-DSA not required, one below the classical floor.
pub fn relay_server_verifier(
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    rule: Rule,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let inner = WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(RelayCert { inner, rule }))
}

#[derive(Debug)]
struct RelayCert {
    inner: Arc<WebPkiServerVerifier>,
    rule: Rule,
}

impl ServerCertVerifier for RelayCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // The usual check first: an invalid certificate says why it is
        // invalid, not that it is weak.
        let ok = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let chain: Vec<CertificateDer<'_>> = std::iter::once(end_entity.clone())
            .chain(intermediates.iter().cloned())
            .collect();
        match self.rule.refuse("the relay's certificate", &chain) {
            None => Ok(ok),
            Some(r) => Err(r.into_rustls()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
