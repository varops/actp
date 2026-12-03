//! The one crypto provider behind every ACTP TLS connection: the relay's
//! WSS, the end-to-end TLS between a caller and a machine ([`crate::e2e`]),
//! the server's HTTPS, the server's and client's connections out, and the
//! relay's issuer.
//!
//! It is aws-lc-rs, which offers the hybrid post-quantum key exchange
//! X25519MLKEM768 first and falls back to the classical groups (X25519,
//! P-256, P-384) for a peer without it. Traffic recorded today then cannot
//! be decrypted later by whoever gets a quantum computer.
//!
//! Certificates and signatures are unchanged (Ed25519, ECDSA and RSA
//! device, caller and server certificates); post-quantum signatures are a
//! later step.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// The crypto provider for every rustls configuration ACTP builds.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(test)]
mod tests {
    use rustls::{NamedGroup, SignatureScheme};

    use super::*;

    #[test]
    fn post_quantum_key_exchange_comes_first() {
        let groups: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        // The classical groups stay, for peers without ML-KEM.
        for g in [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ] {
            assert!(groups.contains(&g), "{g:?} missing from {groups:?}");
        }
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
        let ours = provider()
            .signature_verification_algorithms
            .supported_schemes();
        for s in ring {
            assert!(ours.contains(&s), "{s:?} missing from {ours:?}");
        }
    }
}
