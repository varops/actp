//! Post-quantum key exchange on every hop ([`actp_proto::tls`]).
//!
//! Every TLS configuration ACTP ships, client and server, follows the
//! default while `ACROPOLIS_TLS_KEX` is unset (X25519MLKEM768 only, over
//! TLS 1.3, on every hop); real handshakes between them agree on it; and
//! the device and caller certificates ACTP takes (ML-DSA-65, and with
//! ML-DSA not required ECDSA P-384 and RSA-3072) all log in and prove a
//! machine end to end.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use actp_proto::tls::Hop;
use common::*;
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, PKCS_ECDSA_P384_SHA384,
};
use rustls::NamedGroup;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

/// The provider's first group, after checking it follows the policy of
/// `hop` (tests run without the setting): every hop, the edge included,
/// gets X25519MLKEM768 only over TLS 1.3.
fn first_group_on(hop: Hop, provider: &rustls::crypto::CryptoProvider) -> NamedGroup {
    if std::env::var_os(actp_proto::tls::SETTING).is_none() {
        let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [NamedGroup::X25519MLKEM768], "{hop:?}");
        for s in &provider.cipher_suites {
            assert_eq!(s.version().version, rustls::ProtocolVersion::TLSv1_3);
        }
    }
    provider.kx_groups[0].name()
}

fn pem_certs(p: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(p)
        .unwrap()
        .map(|c| c.unwrap())
        .collect()
}

/// One key of each type device and caller certificates may use: ML-DSA,
/// and the classical floor's, taken with ML-DSA not required.
fn keys() -> Vec<KeyPair> {
    vec![
        KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap(),
        KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap(),
        KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_3072).unwrap(),
    ]
}

fn is_ml_dsa(key: &KeyPair) -> bool {
    key.algorithm() == &rcgen::PKCS_ML_DSA_65
}

/// A client certificate for `cn` with `key`, signed by `issuer`, written as
/// `<cn>.pem` and `<cn>.key` in the PKI folder.
fn client_cert(
    pki: &Pki,
    cn: &str,
    key: &KeyPair,
    issuer: &Issuer<'static, KeyPair>,
) -> (PathBuf, PathBuf) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = p.signed_by(key, issuer).unwrap();
    let (c, k) = (
        pki.dir.join(format!("{cn}.pem")),
        pki.dir.join(format!("{cn}.key")),
    );
    std::fs::write(&c, cert.pem()).unwrap();
    std::fs::write(&k, key.serialize_pem()).unwrap();
    (c, k)
}

fn machine_relay(pki: &Pki, cert: &(PathBuf, PathBuf)) -> actp_server::config::Relay {
    actp_server::config::Relay {
        url: String::new(),
        cert: cert.0.to_string_lossy().into_owned(),
        key: cert.1.to_string_lossy().into_owned(),
        ca: pki.dir.join("relay-ca.pem").to_string_lossy().into_owned(),
        require_ml_dsa: true,
    }
}

/// Opens TLS to the relay at `port` with `tls` and returns the key exchange
/// group both sides agreed on.
async fn relay_handshake(port: u16, tls: Arc<rustls::ClientConfig>) -> NamedGroup {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let s = tokio_rustls::TlsConnector::from(tls)
        .connect(name, tcp)
        .await
        .unwrap();
    let conn = s.get_ref().1;
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    conn.negotiated_key_exchange_group().unwrap().name()
}

#[test]
fn every_shipped_config_follows_the_policy() {
    let dir = scratch("pq-configs");
    let pki = Pki::new(&dir);
    let laptop = pki.device("laptop-a", None);
    let pq = NamedGroup::X25519MLKEM768;

    // The relay's WSS: its server side, a machine's and a caller's client side.
    let cfg = actp_relay::config::Config::parse(&relay_yaml(&pki, &dir, "")).unwrap();
    let relay = actp_relay::tls::server_config(&cfg).unwrap();
    assert_eq!(
        first_group_on(Hop::Edge, relay.config.crypto_provider()),
        pq
    );
    let machine = actp_server::relay::client_tls(&machine_relay(&pki, &laptop)).unwrap();
    assert_eq!(first_group_on(Hop::Actp, machine.crypto_provider()), pq);
    let route = pki.route("laptop-a");
    assert_eq!(
        first_group_on(Hop::Actp, route.relay_tls.crypto_provider()),
        pq
    );

    // End to end, caller to machine, inside the relayed stream.
    assert_eq!(
        first_group_on(Hop::Actp, route.machine_tls.crypto_provider()),
        pq
    );
    let e2e = actp_proto::e2e::server_config(
        pem_certs(&laptop.0),
        PrivateKeyDer::from_pem_file(&laptop.1).unwrap(),
    )
    .unwrap();
    assert_eq!(first_group_on(Hop::Actp, e2e.crypto_provider()), pq);

    // The server's own HTTPS, and the client's TLS to a server directly.
    let https = actp_server::http::tls_config_from_pem(
        &pki.dir.join("relay.pem").to_string_lossy(),
        &pki.dir.join("relay.key").to_string_lossy(),
    )
    .unwrap();
    assert_eq!(first_group_on(Hop::Edge, https.crypto_provider()), pq);
    let direct = actp_client::default_tls().unwrap();
    assert_eq!(first_group_on(Hop::Edge, direct.crypto_provider()), pq);
    // The relay's issuer client, as `actp-relay tls-check` reaches it.
    let issuer = actp_relay::config::Issuer {
        url: "https://127.0.0.1:8443".into(),
        ca: Some(pki.dir.join("relay-ca.pem")),
        headers: Default::default(),
        paths: vec!["/v1/x".into()],
        rate: actp_relay::config::Rate::default(),
        timeout_seconds: 5,
    };
    match actp_relay::issuer::tls_check_target(&issuer).unwrap() {
        actp_proto::tls::Upstream::Tls { config, .. } => {
            assert_eq!(first_group_on(Hop::Edge, config.crypto_provider()), pq)
        }
        actp_proto::tls::Upstream::PlainHttp { .. } => panic!("https issuer listed as plain"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machines_and_callers_agree_post_quantum_at_the_relay_with_every_key_type() {
    let dir = scratch("pq-relay");
    let pki = Pki::new(&dir);
    let env = start_relay(&pki, &dir).await;
    for (i, key) in keys().iter().enumerate() {
        let alg = key.algorithm();
        // A machine logs in with its device certificate.
        let device = client_cert(&pki, &format!("pq-laptop-{i}"), key, &pki.device_ca);
        let tls = actp_server::relay::client_tls(&machine_relay(&pki, &device)).unwrap();
        assert_eq!(
            relay_handshake(env.port, tls).await,
            NamedGroup::X25519MLKEM768,
            "device {alg:?}"
        );
        // A caller opens tunnels with its caller certificate.
        let caller = client_cert(&pki, &format!("pq-caller-{i}"), key, &pki.caller_ca);
        let route = pki.route_as(&caller, "laptop-a");
        assert_eq!(
            relay_handshake(env.port, route.relay_tls).await,
            NamedGroup::X25519MLKEM768,
            "caller {alg:?}"
        );
    }
}

#[tokio::test]
async fn caller_and_machine_agree_post_quantum_end_to_end_with_every_key_type() {
    let dir = scratch("pq-e2e");
    let pki = Pki::new(&dir);
    for (i, key) in keys().iter().enumerate() {
        let alg = key.algorithm();
        let machine = format!("pq-laptop-{i}");
        let device = client_cert(&pki, &machine, key, &pki.device_ca);
        let server = actp_proto::e2e::server_config(
            pem_certs(&device.0),
            PrivateKeyDer::from_pem_file(&device.1).unwrap(),
        )
        .unwrap();
        let client = actp_client::RelayRoute::from_files_with(
            &machine,
            &pki.dir.join(format!("caller-{CALLER}.pem")),
            &pki.dir.join(format!("caller-{CALLER}.key")),
            Some(&pki.dir.join("relay-ca.pem")),
            &pki.dir.join("device-ca.pem"),
            &[],
            actp_proto::e2e::MachineName::Cn,
            is_ml_dsa(key),
        )
        .unwrap()
        .machine_tls;
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (c, s) = tokio::join!(
            tokio_rustls::TlsConnector::from(client).connect(actp_proto::e2e::server_name(), a),
            tokio_rustls::TlsAcceptor::from(server).accept(b),
        );
        let (c, s) = (c.unwrap(), s.unwrap());
        for group in [
            c.get_ref().1.negotiated_key_exchange_group(),
            s.get_ref().1.negotiated_key_exchange_group(),
        ] {
            assert_eq!(group.unwrap().name(), NamedGroup::X25519MLKEM768, "{alg:?}");
        }
        assert_eq!(c.get_ref().1.alpn_protocol(), Some(actp_proto::e2e::ALPN));
    }
}
