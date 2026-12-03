//! Post-quantum signatures in the private PKI (docs/relay.md): which
//! device and caller certificates are ML-DSA throughout.
//!
//! Every verifier ACTP ships accepts ML-DSA-44, -65 and -87 certificates
//! (the TLS 1.3 signature schemes 0x0904 to 0x0906) beside Ed25519, ECDSA
//! and RSA ones, so a fleet can rotate one device at a time. Once every
//! device and caller has rotated, a relay (`require_ml_dsa`) and a caller
//! (`--require-ml-dsa`) can refuse anything else: [`not_ml_dsa`] says why a
//! chain does not qualify.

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

/// A certificate refused because it is not ML-DSA throughout, under the
/// named setting. Its `Debug` is its message too: rustls shows this error
/// with `{:?}`.
pub struct Refused {
    /// Whose certificate: "the machine's device certificate", "the relay's
    /// certificate".
    pub whose: &'static str,
    /// The setting that refused it: `--require-ml-dsa`, `require_ml_dsa`.
    pub setting: &'static str,
    /// What is not ML-DSA ([`not_ml_dsa`]).
    pub why: String,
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
/// and then [`not_ml_dsa`] on the chain it presented: with `setting` on, a
/// machine (`require_ml_dsa` in its `relay` section) or a caller
/// (`--require-ml-dsa`) also refuses a relay whose certificate is not
/// ML-DSA throughout.
pub fn ml_dsa_only_server_verifier(
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    setting: &'static str,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let inner = WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(MlDsaOnly { inner, setting }))
}

#[derive(Debug)]
struct MlDsaOnly {
    inner: Arc<WebPkiServerVerifier>,
    setting: &'static str,
}

impl ServerCertVerifier for MlDsaOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // The usual check first: an invalid certificate says why it is
        // invalid, not that it is classical.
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
        match not_ml_dsa(&chain) {
            None => Ok(ok),
            Some(why) => Err(Refused {
                whose: "the relay's certificate",
                setting: self.setting,
                why,
            }
            .into_rustls()),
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
