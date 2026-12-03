//! `ACROPOLIS_TLS_KEX` ([`actp_proto::tls`]) in real handshakes: `pq-only`
//! (the default) refuses a peer without X25519MLKEM768 and says so, naming
//! the setting; `prefer-pq` falls back to classical; and against a
//! post-quantum peer both agree on X25519MLKEM768. Plus the check that
//! `actp tls-check` and `actp-relay tls-check` print.

mod common;

use std::sync::Arc;

use actp_proto::tls::{KexPolicy, SETTING, Upstream};
use common::*;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, ProtocolVersion};

/// A provider with the classical groups only, as a server without ML-KEM.
fn classical() -> Arc<CryptoProvider> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    Arc::new(p)
}

/// A TLS server on 127.0.0.1 with the test relay certificate, built from
/// `provider` and `versions`, answering handshakes until the test ends.
/// Returns its port and a channel with each handshake's server-side result.
async fn tls_server(
    pki: &Pki,
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (
    u16,
    tokio::sync::mpsc::UnboundedReceiver<Result<NamedGroup, std::io::Error>>,
) {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(pki.dir.join("relay.pem"))
            .unwrap()
            .map(|c| c.unwrap())
            .collect();
    let key = PrivateKeyDer::from_pem_file(pki.dir.join("relay.key")).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                let r = acceptor.accept(tcp).await.map(|s| {
                    s.get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name()
                });
                let _ = tx.send(r);
            });
        }
    });
    (port, rx)
}

/// The machine's relay client configuration (what `actp serve` dials the
/// relay with), under `policy`.
fn machine_tls(pki: &Pki, policy: KexPolicy) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(pki.dir.join("relay-ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    Arc::new(
        rustls::ClientConfig::builder_with_provider(actp_proto::tls::provider_for(policy))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

async fn handshake(
    port: u16,
    cfg: Arc<rustls::ClientConfig>,
) -> Result<actp_proto::tls::Negotiated, String> {
    tokio::task::spawn_blocking(move || {
        actp_proto::tls::handshake("127.0.0.1", port, cfg, std::time::Duration::from_secs(5))
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn a_classical_only_server_works_with_prefer_pq_and_is_refused_by_pq_only() {
    let dir = scratch("kex-classical");
    let pki = Pki::new(&dir);
    let (port, _) = tls_server(&pki, classical(), &[&rustls::version::TLS13]).await;

    let got = handshake(port, machine_tls(&pki, KexPolicy::PreferPq))
        .await
        .unwrap();
    assert_eq!(got.group, Some(NamedGroup::X25519));
    assert_eq!(got.version, Some(ProtocolVersion::TLSv1_3));

    // The default (tests run without the setting) is pq-only.
    let e = handshake(port, machine_tls(&pki, KexPolicy::PqOnly))
        .await
        .unwrap_err();
    assert!(e.contains("no post-quantum key exchange"), "{e}");
    assert!(e.contains(&format!("{SETTING}=prefer-pq")), "{e}");
}

#[tokio::test]
async fn a_tls12_only_server_is_refused_by_pq_only_with_the_setting_named() {
    let dir = scratch("kex-tls12");
    let pki = Pki::new(&dir);
    let (port, _) = tls_server(&pki, classical(), &[&rustls::version::TLS12]).await;
    let got = handshake(port, machine_tls(&pki, KexPolicy::PreferPq))
        .await
        .unwrap();
    assert_eq!(got.version, Some(ProtocolVersion::TLSv1_2));
    let e = handshake(port, machine_tls(&pki, KexPolicy::PqOnly))
        .await
        .unwrap_err();
    assert!(e.contains(SETTING), "{e}");
}

#[tokio::test]
async fn a_post_quantum_server_agrees_x25519mlkem768_under_both_policies() {
    let dir = scratch("kex-pq");
    let pki = Pki::new(&dir);
    for server in [KexPolicy::PqOnly, KexPolicy::PreferPq] {
        let (port, mut seen) = tls_server(
            &pki,
            actp_proto::tls::provider_for(server),
            &[&rustls::version::TLS13],
        )
        .await;
        for client in [KexPolicy::PqOnly, KexPolicy::PreferPq] {
            let got = handshake(port, machine_tls(&pki, client)).await.unwrap();
            assert_eq!(
                got.group,
                Some(NamedGroup::X25519MLKEM768),
                "server {server}, client {client}"
            );
            assert_eq!(got.version, Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                seen.recv().await.unwrap().unwrap(),
                NamedGroup::X25519MLKEM768
            );
        }
    }
}

#[tokio::test]
async fn a_pq_only_server_refuses_a_classical_client_and_says_why() {
    let dir = scratch("kex-server");
    let pki = Pki::new(&dir);
    let (port, mut seen) = tls_server(
        &pki,
        actp_proto::tls::provider_for(KexPolicy::PqOnly),
        &[&rustls::version::TLS13],
    )
    .await;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(pki.dir.join("relay-ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let client = Arc::new(
        rustls::ClientConfig::builder_with_provider(classical())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    assert!(handshake(port, client).await.is_err());
    let e = seen.recv().await.unwrap().unwrap_err();
    let said = actp_proto::tls::describe(&e);
    assert!(
        said.contains("peer offered no post-quantum key exchange"),
        "{said}"
    );
    assert!(said.contains(SETTING), "{said}");
}

#[tokio::test]
async fn the_websocket_path_names_the_setting_too() {
    // Machines and callers reach the relay through tokio-tungstenite, whose
    // error wraps the rustls one in an io::Error.
    let dir = scratch("kex-ws");
    let pki = Pki::new(&dir);
    let (port, _) = tls_server(&pki, classical(), &[&rustls::version::TLS13]).await;
    let e = tokio_tungstenite::connect_async_tls_with_config(
        format!("wss://127.0.0.1:{port}/relay/v1/connect"),
        None,
        false,
        Some(tokio_tungstenite::Connector::Rustls(machine_tls(
            &pki,
            KexPolicy::PqOnly,
        ))),
    )
    .await
    .unwrap_err();
    let said = actp_proto::tls::describe(&e);
    assert!(said.contains("no post-quantum key exchange"), "{said}");
    assert!(said.contains(SETTING), "{said}");
}

#[tokio::test]
async fn the_check_prints_version_group_and_verdict_per_upstream() {
    let dir = scratch("kex-check");
    let pki = Pki::new(&dir);
    let (pq_port, _) = tls_server(
        &pki,
        actp_proto::tls::provider_for(KexPolicy::PqOnly),
        &[&rustls::version::TLS13],
    )
    .await;
    let (classical_port, _) = tls_server(&pki, classical(), &[&rustls::version::TLS13]).await;
    let upstreams = |policy| {
        vec![
            Upstream::Tls {
                what: "relay".into(),
                host: "127.0.0.1".into(),
                port: pq_port,
                config: machine_tls(&pki, policy),
            },
            Upstream::Tls {
                what: "issuer".into(),
                host: "127.0.0.1".into(),
                port: classical_port,
                config: machine_tls(&pki, policy),
            },
            Upstream::PlainHttp {
                what: "issuer".into(),
                host: "127.0.0.1".into(),
                port: 8080,
            },
        ]
    };
    for (policy, all_ok) in [(KexPolicy::PqOnly, false), (KexPolicy::PreferPq, true)] {
        let ups = upstreams(policy);
        let (ok, out) = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let ok = actp_proto::tls::check(policy, &ups, &mut out).unwrap();
            (ok, String::from_utf8(out).unwrap())
        })
        .await
        .unwrap();
        assert_eq!(ok, all_ok, "{out}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], format!("{SETTING}={policy}"));
        assert_eq!(
            lines[1],
            format!("relay\t127.0.0.1:{pq_port}\tTLSv1_3\tX25519MLKEM768\tOK")
        );
        match policy {
            KexPolicy::PqOnly => assert!(
                lines[2].starts_with(&format!("issuer\t127.0.0.1:{classical_port}\t-\t-\tFAIL\t"))
                    && lines[2].contains(SETTING),
                "{out}"
            ),
            KexPolicy::PreferPq => assert_eq!(
                lines[2],
                format!("issuer\t127.0.0.1:{classical_port}\tTLSv1_3\tX25519\tOK")
            ),
        }
        assert_eq!(lines[3], "issuer\t127.0.0.1:8080\tplain http (no TLS)");
    }
}

// The binary runs while this runtime serves the handshakes: two threads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_relay_binary_checks_its_issuer_and_refuses_an_unknown_setting() {
    let dir = scratch("kex-relay-bin");
    let pki = Pki::new(&dir);
    let (pq_port, _) = tls_server(
        &pki,
        actp_proto::tls::provider_for(KexPolicy::PqOnly),
        &[&rustls::version::TLS13],
    )
    .await;
    let (classical_port, _) = tls_server(&pki, classical(), &[&rustls::version::TLS13]).await;
    let config = |port: u16| {
        let path = dir.join(format!("relay-{port}.yaml"));
        let issuer = format!(
            "issuer:\n  url: https://127.0.0.1:{port}\n  ca: {}\n  paths: [/v1/x]\n",
            yaml_path(&pki.dir.join("relay-ca.pem"))
        );
        std::fs::write(&path, relay_yaml(&pki, &dir, &issuer)).unwrap();
        path
    };
    let run = |path: &std::path::Path, kex: Option<&str>| {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_actp-relay"));
        cmd.args(["tls-check", "--config"]).arg(path);
        match kex {
            Some(v) => cmd.env(SETTING, v),
            None => cmd.env_remove(SETTING),
        };
        cmd.output().unwrap()
    };

    let out = run(&config(pq_port), None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(
        stdout.contains(&format!(
            "issuer\t127.0.0.1:{pq_port}\tTLSv1_3\tX25519MLKEM768\tOK"
        )),
        "{stdout}"
    );

    let classical_cfg = config(classical_port);
    let out = run(&classical_cfg, None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("FAIL") && stdout.contains(SETTING),
        "{stdout}"
    );
    let out = run(&classical_cfg, Some("prefer-pq"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("\tX25519\tOK"), "{stdout}");

    let out = run(&classical_cfg, Some("classical"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(SETTING) && stderr.contains("pq-only") && stderr.contains("prefer-pq"),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_machine_checks_its_relay_with_the_config_it_dials_with() {
    let dir = scratch("kex-machine");
    let pki = Pki::new(&dir);
    let laptop = pki.device("laptop-a", None);
    let (pq_port, _) = tls_server(
        &pki,
        actp_proto::tls::provider_for(KexPolicy::PqOnly),
        &[&rustls::version::TLS13],
    )
    .await;
    let (classical_port, _) = tls_server(&pki, classical(), &[&rustls::version::TLS13]).await;
    let relay = |port: u16| actp_server::config::Relay {
        url: format!("wss://127.0.0.1:{port}"),
        cert: laptop.0.to_string_lossy().into_owned(),
        key: laptop.1.to_string_lossy().into_owned(),
        ca: pki.dir.join("relay-ca.pem").to_string_lossy().into_owned(),
    };
    let ups = vec![
        actp_server::relay::tls_check_target(&relay(pq_port)).unwrap(),
        actp_server::relay::tls_check_target(&relay(classical_port)).unwrap(),
    ];
    let out = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        let ok = actp_proto::tls::check(KexPolicy::PqOnly, &ups, &mut out).unwrap();
        assert!(!ok);
        String::from_utf8(out).unwrap()
    })
    .await
    .unwrap();
    assert!(
        out.contains(&format!(
            "relay\t127.0.0.1:{pq_port}\tTLSv1_3\tX25519MLKEM768\tOK"
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!("relay\t127.0.0.1:{classical_port}\t-\t-\tFAIL\t")),
        "{out}"
    );
}
