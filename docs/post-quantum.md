# Post-quantum security

actp is post-quantum by default: key exchange is ML-KEM hybrid only, and relay mode (Rust) accepts only ML-DSA certificates. This page lists the defaults, how to make ML-DSA certificates, the escape hatches, and what is still classical.

## Defaults

| What | Default | Escape hatch |
| --- | --- | --- |
| Key exchange, every TLS connection actp makes or accepts (Go and Rust) | X25519MLKEM768 only, TLS 1.3 only | `ACROPOLIS_TLS_KEX=prefer-pq` on the side that must talk to a classical peer |
| TLS 1.3 cipher suites (Rust) | AES-256-GCM and ChaCha20-Poly1305 | none |
| Plain `http://` to a host that is not loopback | refused | `prefer-pq` (warns) |
| Cloudflare tunnel (cloudflared to Cloudflare's edge) | `--post-quantum` | `prefer-pq` |
| Relay: device and caller certificates | ML-DSA only (`require_ml_dsa: true`) | `require_ml_dsa: false`, during a rotation only |
| Relay: its own certificate | ML-DSA only; the relay will not start with another | `require_ml_dsa: false` |
| Machine and caller: the relay's certificate | ML-DSA only, from a private CA (`relay.ca`, `--relay-ca`) | `relay.require_ml_dsa: false`, `--allow-classical` |
| Classical floor, when ML-DSA is turned off | ECDSA P-384 and RSA ≥ 3072 bits; never P-256, Ed25519 or RSA-2048 | none |
| Key continuity proofs | ML-DSA, or ECDSA P-384 while migrating | none |
| Docker image | Debian 13: OpenSSL 3.5, OpenSSH 10 (`mlkem768x25519-sha256`), Node.js with X25519MLKEM768 | none |
| Releases and images | Sigstore build provenance, SBOM for the image | none |

## Make ML-DSA certificates

You need OpenSSL 3.5 or later (`openssl version`). One CA for devices, one for callers, and one for the relay. Keep each CA key offline.

```bash
openssl req -x509 -newkey ML-DSA-65 -nodes -keyout device-ca.key -out device-ca.pem -days 3650 -subj "/CN=Example Device CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
```

```bash
openssl req -new -newkey ML-DSA-65 -nodes -keyout laptop-a.key -out laptop-a.csr -subj "/CN=laptop-a"
```

```bash
printf 'extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\n' > leaf.ext
```

```bash
openssl x509 -req -in laptop-a.csr -CA device-ca.pem -CAkey device-ca.key -days 90 -out laptop-a.pem -extfile leaf.ext
```

Caller certificates are the same with the caller CA. The relay's certificate uses `extendedKeyUsage=serverAuth` and a `subjectAltName` with the relay's host name. Machines and callers must trust the relay CA with `relay.ca` or `--relay-ca`: no public CA issues ML-DSA certificates yet, and the operating system's trust store cannot verify them.

## Rotating a fleet from classical certificates

1. Issue ML-DSA-65 certificates to every device and caller, and an ML-DSA relay certificate.
2. While both kinds exist, set `require_ml_dsa: false` at the relay. Only P-384 and RSA ≥ 3072 classical certificates still work.
3. A machine moves its pin to the new key with a continuity proof signed by the old key (ML-DSA or P-384). Weaker old keys need an admin re-pin.
4. When the relay's audit shows no classical sessions, remove `require_ml_dsa: false`.

## Contingency: if attacks on RSA or elliptic curves get better

The defaults already refuse classical key exchange and classical certificates. If you turned anything off, turn it back on:

1. Remove `ACROPOLIS_TLS_KEX=prefer-pq` everywhere. Find the peers that then fail: they need ML-KEM, or must be retired.
2. Remove `require_ml_dsa: false` from relays and machines, and `--allow-classical` from callers.
3. Re-issue every certificate whose CA key is classical.
4. Rotate actp tokens and the dashboard password if they ever crossed a classical connection. Tokens are random secrets, so a broken key exchange exposes them, not their hashes.

Practise this on a staging relay before you need it: run it with no overrides and see what breaks.

## Check a release

```bash
gh attestation verify actp_<version>_linux_amd64.tar.gz --repo varops/actp
```

```bash
gh attestation verify oci://ghcr.io/varops/actp:<version> --repo varops/actp
```

## Still classical

- **Public certificates.** Cloudflare's tunnel certificates and any WebPKI certificate you use with `tls_cert` are RSA or ECDSA. Public CAs do not issue ML-DSA yet.
- **The Go build's certificates.** The Go server and clients check certificates against the system trust store, which holds classical roots only.
- **Sigstore signatures** on releases use ECDSA P-256. There is no post-quantum code signing yet. Apple and Windows code signing are not set up.
- **SSH keys in the image.** OpenSSH 10.5 and later have hybrid `ssh-mldsa44-ed25519` host and user keys, but Debian 13 ships OpenSSH 10.0, so keys in the image are classical. The SSH key exchange in the image is post-quantum.
- **The dashboard** is plain HTTP. Keep it on loopback or behind your own HTTPS proxy.
