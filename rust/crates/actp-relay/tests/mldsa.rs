//! ML-DSA in the private PKI (docs/relay.md, "Certificates and ML-DSA").
//!
//! New CA, device and caller certificates in these tests are ML-DSA-65
//! (`common::new_key`). Here: ML-DSA-65 really signs the handshakes
//! (scheme 0x0905); a mixed fleet of ML-DSA and classical certificates
//! works side by side; `require_ml_dsa` at the relay and
//! `--require-ml-dsa` at a caller refuse the classical ones, naming the
//! setting; and a machine moves from a classical key to an ML-DSA one with
//! key continuity, before and after the switch.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
};
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName};
use serde_json::{Value, json};

fn pem_certs(p: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(p)
        .unwrap()
        .map(|c| c.unwrap())
        .collect()
}

fn rsa_key() -> KeyPair {
    KeyPair::from_pem_and_sign_algo(
        include_str!("fixtures/rsa-2048-test.key"),
        &rcgen::PKCS_RSA_SHA256,
    )
    .unwrap()
}

/// A client certificate for `cn` with `key`, signed by `issuer`, written as
/// `<file>.pem` and `<file>.key` in the PKI folder.
fn leaf(
    pki: &Pki,
    cn: &str,
    file: &str,
    key: &KeyPair,
    issuer: &Issuer<'static, KeyPair>,
) -> (PathBuf, PathBuf) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = p.signed_by(key, issuer).unwrap();
    let (c, k) = (
        pki.dir.join(format!("{file}.pem")),
        pki.dir.join(format!("{file}.key")),
    );
    std::fs::write(&c, cert.pem()).unwrap();
    std::fs::write(&k, key.serialize_pem()).unwrap();
    (c, k)
}

/// A classical (ECDSA P-384) CA, added to the relay's roots in `roots`
/// beside the ML-DSA one `Pki::new` made: the fleet in the middle of its
/// rotation.
fn classical_ca(pki: &Pki, cn: &str, roots: &str) -> Issuer<'static, KeyPair> {
    let (p, k, pem) = ca_with(cn, KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap());
    let path = pki.dir.join(roots);
    let mut all = std::fs::read_to_string(&path).unwrap();
    all.push_str(&pem);
    std::fs::write(&path, all).unwrap();
    Issuer::new(p, k)
}

fn reload(env: &RelayEnv, pki: &Pki, extra: &str) {
    let cfg = actp_relay::config::Config::parse(&relay_yaml(pki, &env.dir, extra)).unwrap();
    let tls = actp_relay::tls::server_config(&cfg).unwrap();
    env.relay.reload(cfg, tls);
}

/// What the relay answers a GET by whoever holds `cert`: status and body.
async fn get_as(pki: &Pki, port: u16, cert: &(PathBuf, PathBuf), path: &str) -> (u16, Value) {
    let tls = device_tls(pki, port, cert).await;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = http::Request::get(path)
        .header("host", "localhost")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    use http_body_util::BodyExt;
    let body = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes())
        .unwrap_or(Value::Null);
    (status, body)
}

const MACHINE_ROUTE: &str = "/relay/v1/issuer/v1/anything";

// ---- the handshake signatures ----

/// Records the signature scheme of the handshake signature it checks.
#[derive(Debug)]
struct Recording<V> {
    inner: V,
    seen: Arc<Mutex<Vec<SignatureScheme>>>,
}

impl ClientCertVerifier for Recording<Arc<dyn ClientCertVerifier>> {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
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
        self.seen.lock().unwrap().push(dss.scheme);
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Takes any server certificate, but checks and records the handshake
/// signature made with its key.
#[derive(Debug)]
struct SignatureOnly {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
    seen: Arc<Mutex<Vec<SignatureScheme>>>,
}

impl ServerCertVerifier for SignatureOnly {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.seen.lock().unwrap().push(dss.scheme);
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[tokio::test]
async fn ml_dsa_65_keys_sign_the_handshakes_with_scheme_0x0905() {
    let dir = scratch("mldsa-schemes");
    let pki = Pki::new(&dir);
    let device = pki.device("laptop-a", None);
    let provider = actp_proto::tls::provider(actp_proto::tls::Hop::Actp);

    // A machine logging in to the relay: its device certificate, as a TLS
    // client certificate, verified up to the ML-DSA-65 device root.
    let mut store = rustls::RootCertStore::empty();
    for c in pem_certs(&pki.dir.join("device-ca.pem")) {
        store.add(c).unwrap();
    }
    let seen: Arc<Mutex<Vec<SignatureScheme>>> = Arc::default();
    let verifier = Recording {
        inner: rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(store),
            provider.clone(),
        )
        .build()
        .unwrap(),
        seen: seen.clone(),
    };
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(
            pem_certs(&pki.dir.join("relay.pem")),
            PrivateKeyDer::from_pem_file(pki.dir.join("relay.key")).unwrap(),
        )
        .unwrap();
    let client = actp_server::relay::client_tls(&actp_server::config::Relay {
        url: String::new(),
        cert: device.0.to_string_lossy().into_owned(),
        key: device.1.to_string_lossy().into_owned(),
        ca: pki.dir.join("relay-ca.pem").to_string_lossy().into_owned(),
        require_ml_dsa: false,
    })
    .unwrap();
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (c, s) = tokio::join!(
        tokio_rustls::TlsConnector::from(client)
            .connect(ServerName::try_from("localhost").unwrap(), a),
        tokio_rustls::TlsAcceptor::from(Arc::new(server)).accept(b),
    );
    let s = s.unwrap();
    c.unwrap();
    assert_eq!(*seen.lock().unwrap(), [SignatureScheme::ML_DSA_65]);
    assert_eq!(u16::from(SignatureScheme::ML_DSA_65), 0x0905);
    let presented = s.get_ref().1.peer_certificates().unwrap();
    assert_eq!(
        actp_proto::pki::key_algorithm(&presented[0]).as_deref(),
        Some("ML-DSA-65")
    );
    assert_eq!(actp_proto::pki::not_ml_dsa(presented), None);

    // A machine answering a caller end to end: its device certificate as
    // the TLS server certificate.
    let seen: Arc<Mutex<Vec<SignatureScheme>>> = Arc::default();
    let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SignatureOnly {
            algorithms: provider.signature_verification_algorithms,
            seen: seen.clone(),
        }))
        .with_no_client_auth();
    client.alpn_protocols = vec![actp_proto::e2e::ALPN.to_vec()];
    let server = actp_proto::e2e::server_config(
        pem_certs(&device.0),
        PrivateKeyDer::from_pem_file(&device.1).unwrap(),
    )
    .unwrap();
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (c, s) = tokio::join!(
        tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(actp_proto::e2e::server_name(), a),
        tokio_rustls::TlsAcceptor::from(server).accept(b),
    );
    c.unwrap();
    s.unwrap();
    assert_eq!(*seen.lock().unwrap(), [SignatureScheme::ML_DSA_65]);
}

// ---- a mixed fleet, then require_ml_dsa ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mixed_fleet_works_until_require_ml_dsa_refuses_the_classical_part() {
    let dir = scratch("mldsa-fleet");
    let pki = Pki::new(&dir);
    let old_devices = classical_ca(&pki, "classical device CA", "device-ca.pem");
    let old_callers = classical_ca(&pki, "classical caller CA", "caller-ca.pem");
    let env = start_relay(&pki, &dir).await;

    // The fleet: rotated, not yet rotated (each classical key type), and
    // the two halfway states.
    let pq = pki.device("laptop-pq", None);
    let p256 = leaf(
        &pki,
        "laptop-p256",
        "laptop-p256",
        &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
        &old_devices,
    );
    let ed = leaf(
        &pki,
        "laptop-ed",
        "laptop-ed",
        &KeyPair::generate_for(&PKCS_ED25519).unwrap(),
        &old_devices,
    );
    let rsa = leaf(&pki, "laptop-rsa", "laptop-rsa", &rsa_key(), &old_devices);
    let pq_under_old = leaf(&pki, "laptop-half", "laptop-half", &new_key(), &old_devices);
    let p384_under_pq = leaf(
        &pki,
        "laptop-hsm",
        "laptop-hsm",
        &KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap(),
        &pki.device_ca,
    );
    let fleet = [&pq, &p256, &ed, &rsa, &pq_under_old, &p384_under_pq];
    for m in fleet {
        let got = as_machine(&pki, env.port, m).await;
        assert!(is(&got, ACCEPTED), "{m:?}: {got:?}");
    }

    // Callers of both kinds reach machines of both kinds end to end.
    let pq_caller = pki.caller(CALLER, None); // the default: ML-DSA-65
    let old_caller = leaf(
        &pki,
        "it-old",
        "caller-it-old",
        &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
        &old_callers,
    );
    let mut a = start_laptop(&pki, "laptop-pq", env.port, pq.clone()).await;
    let mut b = start_laptop(&pki, "laptop-p256", env.port, p256.clone()).await;
    a.wait_connected().await;
    b.wait_connected().await;
    for (caller, machine) in [
        (&pq_caller, "laptop-pq"),
        (&pq_caller, "laptop-p256"),
        (&old_caller, "laptop-pq"),
        (&old_caller, "laptop-p256"),
    ] {
        let route = pki.route_as(caller, machine);
        let mut c = Caller::start_with(&pki, env.port, machine, |o| o.relay = Some(route));
        let r = c.call(1, "initialize", json!({"protocolVersion": 1})).await;
        assert!(r.get("result").is_some(), "{caller:?} to {machine}: {r}");
    }

    // Before turning it on, the operator sees what is still classical: each
    // machine's key type, a count, and the callers in the audit.
    let (status, list) = request(&pki, env.port, "GET", "/relay/v1/machines", ADMIN, None).await;
    assert_eq!(status, 200, "{list}");
    let machine = |name: &str| {
        list["machines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["machine"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(machine("laptop-pq")["key_algorithm"], "ML-DSA-65");
    assert_eq!(machine("laptop-pq")["ml_dsa"], true);
    assert_eq!(machine("laptop-p256")["key_algorithm"], "ECDSA");
    assert_eq!(machine("laptop-p256")["ml_dsa"], false);
    // Pinned by a request, never online: not known yet.
    assert_eq!(machine("laptop-ed")["ml_dsa"], Value::Null);
    assert_eq!(
        list["certificates"],
        json!({"ml_dsa": 1, "classical": 1, "unknown": 4}),
        "{list}"
    );
    assert!(
        env.audit_has("machine_online", |e| e["machine"] == "laptop-p256"
            && e["key_algorithm"] == "ECDSA"
            && e["ml_dsa"] == false)
    );
    assert!(env.audit_has("session_open", |e| e["caller"] == "it-old"
        && e["caller_key_algorithm"] == "ECDSA"
        && e["caller_ml_dsa"] == false));
    assert!(env.audit_has("session_open", |e| e["caller"] == CALLER
        && e["caller_key_algorithm"] == "ML-DSA-65"
        && e["caller_ml_dsa"] == true));

    // A classical caller's session, open across the switch.
    let route = pki.route_as(&old_caller, "laptop-pq");
    let mut held = Caller::start_with(&pki, env.port, "laptop-pq", |o| o.relay = Some(route));
    let r = held
        .call(1, "initialize", json!({"protocolVersion": 1}))
        .await;
    assert!(r.get("result").is_some(), "{r}");

    // Every device has rotated, says the operator: require ML-DSA.
    reload(&env, &pki, "require_ml_dsa: true\n");
    eventually("the classical caller's session is cut", || {
        env.audit_has("session_closed", |e| {
            e["caller"] == "it-old" && e["reason"] == "caller_not_ml_dsa"
        })
    })
    .await;
    drop(held);
    eventually("the classical machine is cut off", || {
        env.relay
            .machines()
            .iter()
            .any(|m| m.machine == "laptop-p256" && !m.online)
    })
    .await;
    assert!(
        env.audit_has("machine_offline", |e| e["machine"] == "laptop-p256"
            && e["reason"] == "not_ml_dsa")
    );
    assert!(
        env.relay
            .machines()
            .iter()
            .any(|m| m.machine == "laptop-pq" && m.online)
    );
    drop(b);

    // Only the machine that is ML-DSA throughout gets in; the refusal says
    // why and names the setting.
    let got = as_machine(&pki, env.port, &pq).await;
    assert!(is(&got, ACCEPTED), "{got:?}");
    for (m, why) in [
        (&p256, "key is ECDSA"),
        (&ed, "key is Ed25519"),
        (&rsa, "key is RSA"),
        (&pq_under_old, "is signed with ECDSA with SHA-384 by its CA"),
        (&p384_under_pq, "key is ECDSA"),
    ] {
        let (status, body) = get_as(&pki, env.port, m, MACHINE_ROUTE).await;
        assert_eq!(status, 403, "{m:?}: {body}");
        assert_eq!(body["error"], "bad_device_certificate", "{body}");
        let msg = body["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("require_ml_dsa") && msg.contains(why),
            "{m:?}: {msg}"
        );
    }

    // Callers too: the classical one is refused, naming the setting.
    let (status, body) = get_as(&pki, env.port, &old_caller, "/relay/v1/tunnel/laptop-pq").await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "bad_caller_certificate", "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("require_ml_dsa"),
        "{body}"
    );
    let route = pki.route_as(&pq_caller, "laptop-pq");
    let mut c = Caller::start_with(&pki, env.port, "laptop-pq", |o| o.relay = Some(route));
    let r = c.call(1, "initialize", json!({"protocolVersion": 1})).await;
    assert!(r.get("result").is_some(), "{r}");

    // And off again: the classical machines are back.
    reload(&env, &pki, "");
    let got = as_machine(&pki, env.port, &ed).await;
    assert!(is(&got, ACCEPTED), "{got:?}");
    drop(a);
}

// ---- a caller's own check ----

#[tokio::test]
async fn a_caller_with_require_ml_dsa_refuses_a_classical_machine_certificate() {
    let dir = scratch("mldsa-caller");
    let pki = Pki::new(&dir);
    let old_devices = classical_ca(&pki, "classical device CA", "device-ca.pem");
    let roots = pem_certs(&pki.dir.join("device-ca.pem"));
    let machines = [
        ("laptop-pq", pki.device("laptop-pq", None), None),
        (
            "laptop-p256",
            leaf(
                &pki,
                "laptop-p256",
                "laptop-p256",
                &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
                &old_devices,
            ),
            Some("key is ECDSA"),
        ),
        (
            "laptop-half",
            leaf(&pki, "laptop-half", "laptop-half", &new_key(), &old_devices),
            Some("is signed with ECDSA with SHA-384 by its CA"),
        ),
    ];
    for (name, cert, refused) in machines {
        for require in [false, true] {
            let client = actp_proto::e2e::client_config_with(
                &roots,
                &[],
                actp_proto::e2e::MachineName::Cn,
                name,
                require,
            )
            .unwrap();
            let server = actp_proto::e2e::server_config(
                pem_certs(&cert.0),
                PrivateKeyDer::from_pem_file(&cert.1).unwrap(),
            )
            .unwrap();
            let (a, b) = tokio::io::duplex(64 * 1024);
            let (c, _) = tokio::join!(
                tokio_rustls::TlsConnector::from(client).connect(actp_proto::e2e::server_name(), a),
                tokio_rustls::TlsAcceptor::from(server).accept(b),
            );
            match (require, refused) {
                (true, Some(why)) => {
                    let e = c.unwrap_err().to_string();
                    assert!(
                        e.contains("--require-ml-dsa") && e.contains(why),
                        "{name}: {e}"
                    );
                }
                _ => {
                    c.unwrap();
                }
            }
        }
    }
}

// ---- key continuity across the change ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_moves_from_a_classical_key_to_ml_dsa_with_continuity() {
    let dir = scratch("mldsa-rekey");
    let pki = Pki::new(&dir);
    let old_devices = classical_ca(&pki, "classical device CA", "device-ca.pem");
    let env = start_relay(&pki, &dir).await;
    let rekey = "/relay/v1/rekey";

    // On a classical certificate today, pinned.
    let old = leaf(
        &pki,
        "laptop-a",
        "old",
        &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
        &old_devices,
    );
    assert!(is(&as_machine(&pki, env.port, &old).await, ACCEPTED));

    // The MDM issues an ML-DSA-65 certificate under the new root; the old
    // ECDSA key vouches for it.
    let next = leaf(&pki, "laptop-a", "next", &new_key(), &pki.device_ca);
    let n = nonce(&pki, env.port, &old).await;
    let p = proof(&next, &old, "laptop-a", &n, &n);
    assert_eq!(
        p["scheme"],
        u16::from(SignatureScheme::ECDSA_NISTP256_SHA256)
    );
    let (s, b) = post_as(&pki, env.port, &old, rekey, p).await;
    assert_eq!(s, 200, "{b}");
    assert!(is(&as_machine(&pki, env.port, &next).await, ACCEPTED));
    assert!(is(&as_machine(&pki, env.port, &old).await, KEY_CHANGED));

    // The switch: the machine is on ML-DSA, so nothing changes for it.
    reload(&env, &pki, "require_ml_dsa: true\n");
    assert!(is(&as_machine(&pki, env.port, &next).await, ACCEPTED));

    // A classical key cannot come back through continuity...
    let classical = leaf(
        &pki,
        "laptop-a",
        "p384",
        &KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap(),
        &pki.device_ca,
    );
    let n = nonce(&pki, env.port, &next).await;
    let (s, b) = post_as(
        &pki,
        env.port,
        &next,
        rekey,
        proof(&classical, &next, "laptop-a", &n, &n),
    )
    .await;
    assert_eq!(
        (s, b["error"].as_str()),
        (403, Some("rekey_certificate_not_ml_dsa")),
        "{b}"
    );
    assert!(env.audit_has("machine_refused", |e| e["reason"]
        == "rekey_certificate_not_ml_dsa"));

    // ...and the next ML-DSA key moves with an ML-DSA-65 proof.
    let after = leaf(&pki, "laptop-a", "after", &new_key(), &pki.device_ca);
    let n = nonce(&pki, env.port, &next).await;
    let p = proof(&after, &next, "laptop-a", &n, &n);
    assert_eq!(p["scheme"], 0x0905);
    let (s, b) = post_as(&pki, env.port, &next, rekey, p).await;
    assert_eq!(s, 200, "{b}");
    assert!(is(&as_machine(&pki, env.port, &after).await, ACCEPTED));
    assert!(
        env.audit_has("machine_key_continued", |e| e["machine"] == "laptop-a"
            && e["old_key"] == key_of(&next.0)
            && e["new_key"] == key_of(&after.0))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_machine_rotates_itself_from_ecdsa_to_ml_dsa() {
    let dir = scratch("mldsa-rotate");
    let pki = Pki::new(&dir);
    let old_devices = classical_ca(&pki, "classical device CA", "device-ca.pem");
    let env = start_relay(&pki, &dir).await;
    let cert = leaf(
        &pki,
        "laptop-a",
        "current",
        &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
        &old_devices,
    );
    let files = actp_server::config::Relay {
        url: format!("wss://127.0.0.1:{}", env.port),
        cert: cert.0.to_string_lossy().into_owned(),
        key: cert.1.to_string_lossy().into_owned(),
        ca: pki.dir.join("relay-ca.pem").to_string_lossy().into_owned(),
        require_ml_dsa: false,
    };
    let mut laptop = start_laptop_full(&pki, "laptop-a", env.port, cert.clone(), "", None, |o| {
        o.continuity = Some(files.clone());
        o.continuity_every = Duration::from_millis(200);
    })
    .await;
    laptop.wait_connected().await;
    // The MDM drops the ML-DSA-65 pair next to the current one.
    let next = leaf(&pki, "laptop-a", "renewed", &new_key(), &pki.device_ca);
    let new_key_hash = key_of(&next.0);
    std::fs::copy(&next.0, format!("{}.next", cert.0.display())).unwrap();
    std::fs::copy(&next.1, format!("{}.next", cert.1.display())).unwrap();
    eventually("the pin moved", || {
        env.relay.machines()[0].key.as_deref() == Some(new_key_hash.as_str())
    })
    .await;
    eventually("in place", || key_of(&cert.0) == new_key_hash).await;
    eventually("back online on the new key", || {
        env.relay
            .machines()
            .iter()
            .any(|m| m.machine == "laptop-a" && m.online)
    })
    .await;
    assert_eq!(
        actp_proto::pki::not_ml_dsa(&pem_certs(&cert.0)),
        None,
        "the machine's certificate is ML-DSA now"
    );
    // So the switch leaves it online.
    reload(&env, &pki, "require_ml_dsa: true\n");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        env.relay
            .machines()
            .iter()
            .any(|m| m.machine == "laptop-a" && m.online)
    );
    drop(laptop);
}

// ---- certificates made with OpenSSL, as docs/relay.md says ----

/// An OpenSSL that can make ML-DSA keys: `ACTP_TEST_OPENSSL`, or `openssl`
/// on the PATH if it is 3.5 or later; `None` skips the test (CI runners
/// ship older ones).
fn openssl() -> Option<PathBuf> {
    let bin = std::env::var_os("ACTP_TEST_OPENSSL")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("openssl"));
    let ok = std::process::Command::new(&bin)
        .args(["list", "-signature-algorithms"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("ML-DSA-65"));
    ok.then_some(bin)
}

fn run(openssl: &Path, dir: &Path, args: &[&str]) {
    let out = std::process::Command::new(openssl)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The procedure in docs/relay.md: an ML-DSA-65 root, and a leaf for
/// client use with an ML-DSA-65 key, signed by it.
fn openssl_pki(openssl: &Path, dir: &Path, root: &str, leaf: &str, cn: &str) {
    run(
        openssl,
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ML-DSA-65",
            "-nodes",
            "-keyout",
            &format!("{root}.key"),
            "-out",
            &format!("{root}.pem"),
            "-days",
            "3650",
            "-subj",
            &format!("/CN={root}"),
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    std::fs::write(
        dir.join("leaf.ext"),
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();
    run(
        openssl,
        dir,
        &[
            "req",
            "-new",
            "-newkey",
            "ML-DSA-65",
            "-nodes",
            "-keyout",
            &format!("{leaf}.key"),
            "-out",
            &format!("{leaf}.csr"),
            "-subj",
            &format!("/CN={cn}"),
        ],
    );
    run(
        openssl,
        dir,
        &[
            "x509",
            "-req",
            "-in",
            &format!("{leaf}.csr"),
            "-CA",
            &format!("{root}.pem"),
            "-CAkey",
            &format!("{root}.key"),
            "-days",
            "365",
            "-out",
            &format!("{leaf}.pem"),
            "-extfile",
            "leaf.ext",
        ],
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ml_dsa_certificates_made_with_openssl_work_end_to_end() {
    let Some(openssl) = openssl() else {
        eprintln!(
            "skipped: no OpenSSL with ML-DSA (set ACTP_TEST_OPENSSL to OpenSSL 3.5 or later)"
        );
        return;
    };
    let dir = scratch("mldsa-openssl");
    let pki = Pki::new(&dir);
    // The org's roots and certificates, all from OpenSSL.
    openssl_pki(&openssl, &pki.dir, "device-ca", "laptop-a", "laptop-a");
    openssl_pki(&openssl, &pki.dir, "caller-ca", "caller-it", "it-bridge");
    let device = (pki.dir.join("laptop-a.pem"), pki.dir.join("laptop-a.key"));
    let caller = (pki.dir.join("caller-it.pem"), pki.dir.join("caller-it.key"));
    let env = start_relay_with(&pki, &dir, "require_ml_dsa: true\n").await;

    // OpenSSL's ML-DSA private keys (seed and expanded key) load, sign the
    // handshake, and sign a continuity proof.
    assert!(is(&as_machine(&pki, env.port, &device).await, ACCEPTED));
    let key = PrivateKeyDer::from_pem_file(&device.1).unwrap();
    let (scheme, _) = actp_proto::relay::rekey_sign(&key, b"x").unwrap();
    assert_eq!(scheme, 0x0905);
    let mut laptop = start_laptop(&pki, "laptop-a", env.port, device.clone()).await;
    laptop.wait_connected().await;
    let route = pki.route_as(&caller, "laptop-a");
    let mut c = Caller::start_with(&pki, env.port, "laptop-a", |o| o.relay = Some(route));
    let r = c.call(1, "initialize", json!({"protocolVersion": 1})).await;
    assert!(r.get("result").is_some(), "{r}");
    drop(laptop);
}

// ---- the relay's own certificate ----

/// Replaces the relay's own certificate with one for `key`, under the relay
/// CA (ML-DSA-65, as every test CA).
fn relay_cert(pki: &Pki, key: KeyPair) {
    let mut p =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    p.distinguished_name.push(DnType::CommonName, "relay");
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = p.signed_by(&key, &pki.relay_ca).unwrap();
    std::fs::write(pki.dir.join("relay.pem"), cert.pem()).unwrap();
    std::fs::write(pki.dir.join("relay.key"), key.serialize_pem()).unwrap();
}

async fn connect(port: u16, tls: Arc<rustls::ClientConfig>) -> Result<(), String> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    tokio_rustls::TlsConnector::from(tls)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machines_and_callers_that_require_ml_dsa_check_the_relays_certificate_too() {
    let dir = scratch("mldsa-relay-cert");
    let pki = Pki::new(&dir);
    let device = pki.device("laptop-a", None);
    let caller = pki.caller(CALLER, None);
    let machine_tls = |require| {
        actp_server::relay::client_tls(&actp_server::config::Relay {
            url: String::new(),
            cert: device.0.to_string_lossy().into_owned(),
            key: device.1.to_string_lossy().into_owned(),
            ca: pki.dir.join("relay-ca.pem").to_string_lossy().into_owned(),
            require_ml_dsa: require,
        })
        .unwrap()
    };
    let caller_tls = |require| {
        actp_client::RelayRoute::from_files_with(
            "laptop-a",
            &caller.0,
            &caller.1,
            Some(&pki.dir.join("relay-ca.pem")),
            &pki.dir.join("device-ca.pem"),
            &[],
            actp_proto::e2e::MachineName::Cn,
            require,
        )
        .unwrap()
        .relay_tls
    };

    // A relay on a classical (ECDSA) certificate under the ML-DSA root.
    relay_cert(
        &pki,
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
    );
    let env = start_relay(&pki, &dir).await;
    connect(env.port, machine_tls(false)).await.unwrap();
    connect(env.port, caller_tls(false)).await.unwrap();
    let e = connect(env.port, machine_tls(true)).await.unwrap_err();
    assert!(
        e.contains("the relay's certificate is refused under require_ml_dsa")
            && e.contains("key is ECDSA"),
        "{e}"
    );
    let e = connect(env.port, caller_tls(true)).await.unwrap_err();
    assert!(
        e.contains("the relay's certificate is refused under --require-ml-dsa"),
        "{e}"
    );
    drop(env);

    // An ML-DSA-65 relay certificate: taken either way.
    relay_cert(&pki, new_key());
    let env = start_relay(&pki, &dir).await;
    for require in [false, true] {
        connect(env.port, machine_tls(require)).await.unwrap();
        connect(env.port, caller_tls(require)).await.unwrap();
    }
    // The usual check still comes first: an unknown root says so.
    let other = scratch("mldsa-relay-cert-other");
    let stranger = Pki::new(&other);
    let route = actp_client::RelayRoute::from_files_with(
        "laptop-a",
        &caller.0,
        &caller.1,
        Some(&stranger.dir.join("relay-ca.pem")),
        &pki.dir.join("device-ca.pem"),
        &[],
        actp_proto::e2e::MachineName::Cn,
        true,
    )
    .unwrap();
    let e = connect(env.port, route.relay_tls).await.unwrap_err();
    assert!(
        e.contains("invalid peer certificate") && !e.contains("require"),
        "{e}"
    );
}

// ---- which reason comes first ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_classical_certificate_is_refused_as_revoked() {
    let dir = scratch("mldsa-revoked");
    let pki = Pki::new(&dir);
    let old_devices = classical_ca(&pki, "classical device CA", "device-ca.pem");
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "laptop-old");
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    p.serial_number = Some(rcgen::SerialNumber::from(77u64));
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = p.signed_by(&key, &old_devices).unwrap();
    let old = (
        pki.dir.join("laptop-old.pem"),
        pki.dir.join("laptop-old.key"),
    );
    std::fs::write(&old.0, cert.pem()).unwrap();
    std::fs::write(&old.1, key.serialize_pem()).unwrap();
    // Every device CA publishes a list; nothing is revoked yet.
    let crls = |revoked: &[u64]| {
        format!(
            "device_crls: [{}, {}]\n",
            yaml_path(&pki.crl("pq.crl", &[], false)),
            yaml_path(&pki.crl_by(&old_devices, "old.crl", revoked, false)),
        )
    };
    let env = start_relay_with(&pki, &dir, &crls(&[])).await;

    // One connection, open before and after the reload.
    let tls = device_tls(&pki, env.port, &old).await;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let mut ask = async || {
        let req = http::Request::get(MACHINE_ROUTE)
            .header("host", "localhost")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        use http_body_util::BodyExt;
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap_or(Value::Null);
        (status, body)
    };
    assert_eq!(ask().await.0, 404, "accepted first");

    // Revoked and classical at once: the revocation is the reason given.
    reload(
        &env,
        &pki,
        &format!("{}require_ml_dsa: true\n", crls(&[77])),
    );
    let (status, body) = ask().await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        body["message"], "the device certificate is no longer valid",
        "{body}"
    );
    // A new connection is refused in the handshake, for the revocation.
    let tls = device_tls(&pki, env.port, &old).await;
    let refused = async {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await?;
        tokio::spawn(conn);
        let req = http::Request::get(MACHINE_ROUTE)
            .header("host", "localhost")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        sender.send_request(req).await.map(|_| ())
    }
    .await
    .unwrap_err();
    // The relay's alert says why; on Windows the connection is often reset
    // before the alert is read, so there only the refusal is certain.
    let said = format!("{refused:?}");
    assert!(!said.contains("require_ml_dsa"), "{said}");
    if !cfg!(windows) {
        assert!(said.contains("CertificateRevoked"), "{said}");
    }
    // Not revoked, only classical: the setting is the reason.
    reload(&env, &pki, &format!("{}require_ml_dsa: true\n", crls(&[])));
    let (_, body) = get_as(&pki, env.port, &old, MACHINE_ROUTE).await;
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("require_ml_dsa"),
        "{body}"
    );
}
