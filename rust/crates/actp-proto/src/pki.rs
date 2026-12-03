//! Post-quantum signatures in the private PKI (docs/relay.md): which
//! device and caller certificates are ML-DSA throughout.
//!
//! Every verifier ACTP ships accepts ML-DSA-44, -65 and -87 certificates
//! (the TLS 1.3 signature schemes 0x0904 to 0x0906) beside Ed25519, ECDSA
//! and RSA ones, so a fleet can rotate one device at a time. Once every
//! device and caller has rotated, a relay (`require_ml_dsa`) and a caller
//! (`--require-ml-dsa`) can refuse anything else: [`not_ml_dsa`] says why a
//! chain does not qualify.

use rustls::pki_types::CertificateDer;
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
        let what = if i == 0 {
            "the certificate".to_string()
        } else {
            format!("intermediate {i}")
        };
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
