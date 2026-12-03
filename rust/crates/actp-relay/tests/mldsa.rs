//! ML-DSA in the private PKI (docs/relay.md, "Certificates and ML-DSA").
//!
//! New CA, device and caller certificates in these tests are ML-DSA-65
//! (`common::new_key`). Here: ML-DSA-65 really signs the handshakes
//! (scheme 0x0905); `require_ml_dsa` (on by default) at the relay and the
//! machine, and a caller without `--allow-classical`, refuse classical
//! certificates, naming the setting; with it off, for a migration, a mixed
//! fleet works side by side above the classical floor (ML-DSA, ECDSA P-384
//! or P-521, RSA-3072), and anything below it is still refused; the relay
//! refuses to start on a certificate of its own that falls short; and a
//! machine moves from a classical key to an ML-DSA one with key continuity,
//! before and after the switch.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ECDSA_P521_SHA512, PKCS_ED25519, PKCS_RSA_SHA256, RsaKeySize,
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

/// RSA-2048, below the floor: a fixed test key (fixtures/README.md).
fn rsa_2048() -> KeyPair {
    KeyPair::from_pem_and_sign_algo(include_str!("fixtures/rsa-2048-test.key"), &PKCS_RSA_SHA256)
        .unwrap()
}

fn rsa_3072() -> KeyPair {
    KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_3072).unwrap()
}

fn p256() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

fn p384() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap()
}

/// The relay with ML-DSA not required: a fleet in the middle of its
/// rotation.
const MIGRATING: &str = "require_ml_dsa: false\n";

/// A caller's route with `--allow-classical`.
fn classical_route(
    pki: &Pki,
    caller: &(PathBuf, PathBuf),
    machine: &str,
) -> actp_client::RelayRoute {
    actp_client::RelayRoute::from_files_with(
        machine,
        &caller.0,
        &caller.1,
        Some(&pki.dir.join("relay-ca.pem")),
        &pki.dir.join("device-ca.pem"),
        &[],
        actp_proto::e2e::MachineName::Cn,
        false,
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
    classical_ca_with(pki, cn, roots, p384())
}

/// [`classical_ca`] with `key`.
fn classical_ca_with(pki: &Pki, cn: &str, roots: &str, key: KeyPair) -> Issuer<'static, KeyPair> {
    let (p, k, pem) = ca_with(cn, key);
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
        require_ml_dsa: true,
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
async fn a_mixed_fleet_above_the_floor_works_until_require_ml_dsa_is_back_on() {
    let dir = scratch("mldsa-fleet");
    let pki = Pki::new(&dir);
    let old_devices = classical_ca(&pki, "classical device CA", "device-ca.pem");
    let old_callers = classical_ca(&pki, "classical caller CA", "caller-ca.pem");
    let weak_devices = classical_ca_with(&pki, "P-256 device CA", "device-ca.pem", p256());
    let env = start_relay_with(&pki, &dir, MIGRATING).await;

    // The fleet: rotated, not yet rotated (each key type above the floor),
    // and the two halfway states.
    let pq = pki.device("laptop-pq", None);
    let p384_old = leaf(&pki, "laptop-p384", "laptop-p384", &p384(), &old_devices);
    let rsa = leaf(&pki, "laptop-rsa", "laptop-rsa", &rsa_3072(), &old_devices);
    let pq_under_old = leaf(&pki, "laptop-half", "laptop-half", &new_key(), &old_devices);
    let p384_under_pq = leaf(&pki, "laptop-hsm", "laptop-hsm", &p384(), &pki.device_ca);
    let fleet = [&pq, &p384_old, &rsa, &pq_under_old, &p384_under_pq];
    for m in fleet {
        let got = as_machine(&pki, env.port, m).await;
        assert!(is(&got, ACCEPTED), "{m:?}: {got:?}");
    }

    // Below the floor even now: refused, naming the setting and the floor.
    let p256_old = leaf(&pki, "laptop-p256", "laptop-p256", &p256(), &old_devices);
    let ed = leaf(
        &pki,
        "laptop-ed",
        "laptop-ed",
        &KeyPair::generate_for(&PKCS_ED25519).unwrap(),
        &old_devices,
    );
    let rsa_short = leaf(
        &pki,
        "laptop-rsa2k",
        "laptop-rsa2k",
        &rsa_2048(),
        &old_devices,
    );
    let under_p256 = leaf(
        &pki,
        "laptop-weakca",
        "laptop-weakca",
        &p384(),
        &weak_devices,
    );
    let below = [
        (&p256_old, "key is ECDSA P-256"),
        (&ed, "key is Ed25519"),
        (&rsa_short, "key is RSA of 2048 bits"),
        (&under_p256, "signed with ECDSA with SHA-256 by its CA"),
    ];
    for (m, why) in below {
        let (status, body) = get_as(&pki, env.port, m, MACHINE_ROUTE).await;
        assert_eq!(status, 403, "{m:?}: {body}");
        assert_eq!(body["error"], "bad_device_certificate", "{body}");
        let msg = body["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("require_ml_dsa is off")
                && msg.contains("classical floor")
                && msg.contains(why),
            "{m:?}: {msg}"
        );
    }

    // Callers of both kinds reach machines of both kinds end to end, with
    // --allow-classical where a classical machine is involved.
    let pq_caller = pki.caller(CALLER, None); // the default: ML-DSA-65
    let old_caller = leaf(&pki, "it-old", "caller-it-old", &p384(), &old_callers);
    let weak_caller = leaf(&pki, "it-weak", "caller-it-weak", &p256(), &old_callers);
    let mut a = start_laptop(&pki, "laptop-pq", env.port, pq.clone()).await;
    let mut b = start_laptop(&pki, "laptop-p384", env.port, p384_old.clone()).await;
    a.wait_connected().await;
    b.wait_connected().await;
    for (caller, machine) in [
        (&pq_caller, "laptop-pq"),
        (&pq_caller, "laptop-p384"),
        (&old_caller, "laptop-pq"),
        (&old_caller, "laptop-p384"),
    ] {
        let route = classical_route(&pki, caller, machine);
        let mut c = Caller::start_with(&pki, env.port, machine, |o| o.relay = Some(route));
        let r = c.call(1, "initialize", json!({"protocolVersion": 1})).await;
        assert!(r.get("result").is_some(), "{caller:?} to {machine}: {r}");
    }
    // A caller below the floor is refused.
    let (status, body) = get_as(&pki, env.port, &weak_caller, "/relay/v1/tunnel/laptop-pq").await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "bad_caller_certificate", "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("key is ECDSA P-256"),
        "{body}"
    );

    // Before turning it back on, the operator sees what is still classical:
    // each machine's key type, a count, and the callers in the audit.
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
    assert_eq!(machine("laptop-p384")["key_algorithm"], "ECDSA");
    assert_eq!(machine("laptop-p384")["ml_dsa"], false);
    // Pinned by a request, never online: not known yet.
    assert_eq!(machine("laptop-rsa")["ml_dsa"], Value::Null);
    assert_eq!(
        list["certificates"],
        json!({"ml_dsa": 1, "classical": 1, "unknown": 3}),
        "{list}"
    );
    assert!(
        env.audit_has("machine_online", |e| e["machine"] == "laptop-p384"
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
    let route = classical_route(&pki, &old_caller, "laptop-pq");
    let mut held = Caller::start_with(&pki, env.port, "laptop-pq", |o| o.relay = Some(route));
    let r = held
        .call(1, "initialize", json!({"protocolVersion": 1}))
        .await;
    assert!(r.get("result").is_some(), "{r}");

    // Every device has rotated, says the operator: back to the default.
    reload(&env, &pki, "");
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
            .any(|m| m.machine == "laptop-p384" && !m.online)
    })
    .await;
    assert!(
        env.audit_has("machine_offline", |e| e["machine"] == "laptop-p384"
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
        (&p384_old, "key is ECDSA"),
        (&rsa, "key is RSA"),
        (&pq_under_old, "is signed with ECDSA with SHA-384 by its CA"),
        (&p384_under_pq, "key is ECDSA"),
        (&p256_old, "key is ECDSA"),
        (&ed, "key is Ed25519"),
    ] {
        let (status, body) = get_as(&pki, env.port, m, MACHINE_ROUTE).await;
        assert_eq!(status, 403, "{m:?}: {body}");
        assert_eq!(body["error"], "bad_device_certificate", "{body}");
        let msg = body["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("require_ml_dsa is on") && msg.contains(why),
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

    // And off again: the classical machines above the floor are back, the
    // ones below it are not.
    reload(&env, &pki, MIGRATING);
    let got = as_machine(&pki, env.port, &rsa).await;
    assert!(is(&got, ACCEPTED), "{got:?}");
    let (status, _) = get_as(&pki, env.port, &ed, MACHINE_ROUTE).await;
    assert_eq!(status, 403);
    drop(a);
}

// ---- a caller's own check ----

/// A machine for a caller's check: name, key, issuer, and the refusals
/// expected with ML-DSA required and under the floor.
type Case<'a> = (
    &'a str,
    &'a KeyPair,
    &'a Issuer<'static, KeyPair>,
    Option<&'a str>,
    Option<&'a str>,
);

#[tokio::test]
async fn a_caller_refuses_a_classical_machine_by_default_and_one_below_the_floor_always() {
    let dir = scratch("mldsa-caller");
    let pki = Pki::new(&dir);
    let old_devices = classical_ca(&pki, "classical device CA", "device-ca.pem");
    let weak_devices = classical_ca_with(&pki, "P-256 device CA", "device-ca.pem", p256());
    let rsa_devices = classical_ca_with(&pki, "RSA device CA", "device-ca.pem", rsa_3072());
    let roots = pem_certs(&pki.dir.join("device-ca.pem"));
    let ed_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let p521 = KeyPair::generate_for(&PKCS_ECDSA_P521_SHA512).unwrap();
    // (name, key, issuer, refused with ML-DSA required, refused under the floor)
    let machines: [Case; 9] = [
        ("laptop-pq", &new_key(), &pki.device_ca, None, None),
        (
            "laptop-p384",
            &p384(),
            &old_devices,
            Some("key is ECDSA"),
            None,
        ),
        (
            "laptop-p521",
            &p521,
            &old_devices,
            Some("key is ECDSA"),
            None,
        ),
        (
            "laptop-rsa3k",
            &rsa_3072(),
            &rsa_devices,
            Some("key is RSA"),
            None,
        ),
        (
            "laptop-half",
            &new_key(),
            &old_devices,
            Some("is signed with ECDSA with SHA-384 by its CA"),
            None,
        ),
        (
            "laptop-p256",
            &p256(),
            &old_devices,
            Some("key is ECDSA"),
            Some("key is ECDSA P-256"),
        ),
        (
            "laptop-ed",
            &ed_key,
            &old_devices,
            Some("key is Ed25519"),
            Some("key is Ed25519"),
        ),
        (
            "laptop-rsa2k",
            &rsa_2048(),
            &old_devices,
            Some("key is RSA"),
            Some("key is RSA of 2048 bits"),
        ),
        (
            "laptop-weakca",
            &p384(),
            &weak_devices,
            Some("key is ECDSA"),
            Some("signed with ECDSA with SHA-256 by its CA"),
        ),
    ];
    for (name, key, issuer, on, off) in machines {
        let cert = leaf(&pki, name, name, key, issuer);
        for require in [true, false] {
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
            let (refused, setting) = if require {
                (
                    on,
                    "ML-DSA only (the default; --allow-classical turns it off)",
                )
            } else {
                (off, "the classical floor (--allow-classical)")
            };
            match refused {
                Some(why) => {
                    let e = c.unwrap_err().to_string();
                    assert!(
                        e.contains(setting) && e.contains(why),
                        "{name} (require {require}): {e}"
                    );
                }
                None => {
                    c.unwrap();
                }
            }
        }
    }
    // client_config is the default: ML-DSA required.
    let half = (
        pki.dir.join("laptop-half.pem"),
        pki.dir.join("laptop-half.key"),
    );
    let client = actp_proto::e2e::client_config(
        &roots,
        &[],
        actp_proto::e2e::MachineName::Cn,
        "laptop-half",
    )
    .unwrap();
    let server = actp_proto::e2e::server_config(
        pem_certs(&half.0),
        PrivateKeyDer::from_pem_file(&half.1).unwrap(),
    )
    .unwrap();
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (c, _) = tokio::join!(
        tokio_rustls::TlsConnector::from(client).connect(actp_proto::e2e::server_name(), a),
        tokio_rustls::TlsAcceptor::from(server).accept(b),
    );
    assert!(c.is_err());
}

// ---- key continuity across the change ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_moves_from_a_classical_key_to_ml_dsa_with_continuity() {
    let dir = scratch("mldsa-rekey");
    let pki = Pki::new(&dir);
    let old_devices = classical_ca(&pki, "classical device CA", "device-ca.pem");
    let env = start_relay_with(&pki, &dir, MIGRATING).await;
    let rekey = "/relay/v1/rekey";

    // On a classical (hardware P-384) certificate today, pinned.
    let old = leaf(&pki, "laptop-a", "old", &p384(), &old_devices);
    assert!(is(&as_machine(&pki, env.port, &old).await, ACCEPTED));

    // Continuity to a certificate below the floor is refused even now.
    let weak = leaf(&pki, "laptop-a", "weak", &p256(), &old_devices);
    let n = nonce(&pki, env.port, &old).await;
    let (s, b) = post_as(
        &pki,
        env.port,
        &old,
        rekey,
        proof(&weak, &old, "laptop-a", &n, &n),
    )
    .await;
    assert_eq!(
        (s, b["error"].as_str()),
        (403, Some("rekey_certificate_below_floor")),
        "{b}"
    );

    // The MDM issues an ML-DSA-65 certificate under the new root; the old
    // ECDSA P-384 key vouches for it.
    let next = leaf(&pki, "laptop-a", "next", &new_key(), &pki.device_ca);
    let n = nonce(&pki, env.port, &old).await;
    let p = proof(&next, &old, "laptop-a", &n, &n);
    assert_eq!(
        p["scheme"],
        u16::from(SignatureScheme::ECDSA_NISTP384_SHA384)
    );
    let (s, b) = post_as(&pki, env.port, &old, rekey, p).await;
    assert_eq!(s, 200, "{b}");
    assert!(is(&as_machine(&pki, env.port, &next).await, ACCEPTED));
    assert!(is(&as_machine(&pki, env.port, &old).await, KEY_CHANGED));

    // The switch back to the default: the machine is on ML-DSA, so nothing
    // changes for it.
    reload(&env, &pki, "");
    assert!(is(&as_machine(&pki, env.port, &next).await, ACCEPTED));

    // A classical key cannot come back through continuity...
    let classical = leaf(&pki, "laptop-a", "p384", &p384(), &pki.device_ca);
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
async fn a_running_machine_rotates_itself_from_ecdsa_p384_to_ml_dsa() {
    let dir = scratch("mldsa-rotate");
    let pki = Pki::new(&dir);
    let old_devices = classical_ca(&pki, "classical device CA", "device-ca.pem");
    let env = start_relay_with(&pki, &dir, MIGRATING).await;
    let cert = leaf(&pki, "laptop-a", "current", &p384(), &old_devices);
    let files = actp_server::config::Relay {
        url: format!("wss://127.0.0.1:{}", env.port),
        cert: cert.0.to_string_lossy().into_owned(),
        key: cert.1.to_string_lossy().into_owned(),
        ca: pki.dir.join("relay-ca.pem").to_string_lossy().into_owned(),
        require_ml_dsa: true,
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
    // So the switch back to the default leaves it online.
    reload(&env, &pki, "");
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

/// A TLS server presenting the relay certificate in the PKI folder, as a
/// relay that could not start would: for the clients' own checks.
async fn bare_server(pki: &Pki) -> u16 {
    let cfg = rustls::ServerConfig::builder_with_provider(actp_proto::tls::provider(
        actp_proto::tls::Hop::Edge,
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        pem_certs(&pki.dir.join("relay.pem")),
        PrivateKeyDer::from_pem_file(pki.dir.join("relay.key")).unwrap(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(tcp).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machines_and_callers_check_the_relays_certificate_too() {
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

    // A relay on an ECDSA P-384 certificate under the ML-DSA root, with
    // require_ml_dsa off: only clients that allow classical take it.
    relay_cert(&pki, p384());
    let env = start_relay_with(&pki, &dir, MIGRATING).await;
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
        e.contains("the relay's certificate is refused under ML-DSA only (the default"),
        "{e}"
    );
    drop(env);

    // Below the floor (P-256), clients refuse it even with ML-DSA not
    // required. No relay would start on it, so a bare server presents it.
    relay_cert(&pki, p256());
    let port = bare_server(&pki).await;
    let e = connect(port, machine_tls(false)).await.unwrap_err();
    assert!(
        e.contains("refused under the classical floor (require_ml_dsa is off)")
            && e.contains("key is ECDSA P-256"),
        "{e}"
    );
    let e = connect(port, caller_tls(false)).await.unwrap_err();
    assert!(
        e.contains("refused under the classical floor (--allow-classical)")
            && e.contains("key is ECDSA P-256"),
        "{e}"
    );

    // An ML-DSA-65 relay certificate: taken either way.
    relay_cert(&pki, new_key());
    let env = start_relay(&pki, &dir).await;
    for require in [false, true] {
        connect(env.port, machine_tls(require)).await.unwrap();
        connect(env.port, caller_tls(require)).await.unwrap();
    }
    // The OS trust store holds no ML-DSA roots: without a private CA,
    // machines and callers that require ML-DSA refuse to start.
    let e = actp_client::RelayRoute::from_files_with(
        "laptop-a",
        &caller.0,
        &caller.1,
        None,
        &pki.dir.join("device-ca.pem"),
        &[],
        actp_proto::e2e::MachineName::Cn,
        true,
    )
    .err()
    .unwrap();
    assert!(
        e.contains("--relay-ca") && e.contains("private ML-DSA CA"),
        "{e}"
    );
    let e = actp_server::relay::client_tls(&actp_server::config::Relay {
        url: String::new(),
        cert: device.0.to_string_lossy().into_owned(),
        key: device.1.to_string_lossy().into_owned(),
        ca: String::new(),
        require_ml_dsa: true,
    })
    .unwrap_err()
    .to_string();
    assert!(
        e.contains("relay ca") && e.contains("private ML-DSA CA"),
        "{e}"
    );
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
        e.contains("invalid peer certificate") && !e.contains("refused under"),
        "{e}"
    );
}

#[test]
fn the_relay_refuses_to_start_on_a_certificate_of_its_own_that_falls_short() {
    let dir = scratch("mldsa-relay-start");
    let pki = Pki::new(&dir);
    let setup = |extra: &str| {
        let cfg = actp_relay::config::Config::parse(&relay_yaml(&pki, &dir, extra)).unwrap();
        actp_relay::tls::server_config(&cfg)
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    // ML-DSA-65 (the test default): starts.
    setup("").unwrap();
    // P-384: only with require_ml_dsa off.
    relay_cert(&pki, p384());
    let e = setup("").unwrap_err();
    assert!(
        e.contains("tls_cert") && e.contains("require_ml_dsa is on") && e.contains("key is ECDSA"),
        "{e}"
    );
    setup(MIGRATING).unwrap();
    // Below the floor: never.
    for (key, why) in [
        (p256(), "key is ECDSA P-256"),
        (
            KeyPair::generate_for(&PKCS_ED25519).unwrap(),
            "key is Ed25519",
        ),
        (rsa_2048(), "key is RSA of 2048 bits"),
    ] {
        relay_cert(&pki, key);
        let e = setup(MIGRATING).unwrap_err();
        assert!(
            e.contains("tls_cert") && e.contains("classical floor") && e.contains(why),
            "{e}"
        );
    }
}

#[test]
fn the_classical_floor_judges_every_key_and_signature_up_to_the_root() {
    use actp_proto::pki::{below_floor, check};
    // A leaf with `key` under a fresh self-signed CA with `ca_key`.
    let chain = |ca_key: KeyPair, key: KeyPair| -> Vec<CertificateDer<'static>> {
        let (p, k, _) = ca_with("floor CA", ca_key);
        let issuer = Issuer::new(p, k);
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, "laptop");
        vec![p.signed_by(&key, &issuer).unwrap().der().clone()]
    };
    let ok = [
        chain(new_key(), new_key()),
        chain(p384(), p384()),
        chain(p384(), new_key()),
        chain(new_key(), p384()),
        chain(
            KeyPair::generate_for(&PKCS_ECDSA_P521_SHA512).unwrap(),
            KeyPair::generate_for(&PKCS_ECDSA_P521_SHA512).unwrap(),
        ),
        chain(rsa_3072(), rsa_3072()),
    ];
    for c in &ok {
        assert_eq!(below_floor(c), None);
        assert_eq!(check(c, false), None);
    }
    assert_eq!(check(&ok[0], true), None);
    assert!(
        check(&ok[1], true)
            .unwrap()
            .contains("key is ECDSA, not ML-DSA")
    );
    for (c, why) in [
        (chain(p384(), p256()), "key is ECDSA P-256"),
        (
            chain(p384(), KeyPair::generate_for(&PKCS_ED25519).unwrap()),
            "key is Ed25519",
        ),
        (chain(p384(), rsa_2048()), "key is RSA of 2048 bits"),
        (
            chain(p256(), p384()),
            "signed with ECDSA with SHA-256 by its CA",
        ),
        (
            chain(KeyPair::generate_for(&PKCS_ED25519).unwrap(), p384()),
            "signed with Ed25519 by its CA",
        ),
        (
            chain(rsa_2048(), p384()),
            "signed with RSA with SHA-256 by an RSA key of 2048 bits",
        ),
    ] {
        let e = below_floor(&c).unwrap();
        assert!(e.contains(why) && e.contains("classical floor"), "{e}");
        assert_eq!(check(&c, false), Some(e));
    }
    assert_eq!(below_floor(&[]).as_deref(), Some("no certificate"));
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
    let key = p384();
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
    let env = start_relay_with(&pki, &dir, &format!("{}{MIGRATING}", crls(&[]))).await;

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
