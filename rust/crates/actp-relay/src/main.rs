//! `actp-relay`: the relay server (docs/relay.md).

use std::path::PathBuf;
use std::time::Duration;

use actp_relay::config::{self, Config};
use tokio_util::sync::CancellationToken;

const VERSION: &str = match option_env!("ACTP_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

const USAGE: &str = "actp-relay – the server machines dial out to and callers connect through

Usage:
  actp-relay serve --config FILE
  actp-relay token create          print a new admin token and the hash for the config
  actp-relay tls-check --config FILE
                                   one TLS handshake to the issuer: version, key exchange, OK/FAIL
  actp-relay version

Environment:
  ACROPOLIS_TLS_KEX  pq-only: post-quantum key exchange only, TLS 1.3 only, on every hop
                     prefer-pq: post-quantum first, classical fallback, on every hop
                     unset: pq-only between ACTP programs, prefer-pq at the edge
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let code = match rt.block_on(run(args)) {
        Ok(()) => 0,
        Err((code, msg)) => {
            if !msg.is_empty() {
                eprintln!("actp-relay: {msg}");
            }
            code
        }
    };
    rt.shutdown_timeout(Duration::from_millis(100));
    std::process::exit(code);
}

async fn run(args: Vec<String>) -> Result<(), (i32, String)> {
    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    if let ["serve" | "tls-check", ..] = strs.as_slice() {
        // An unknown key exchange setting refuses to start, never a default.
        actp_proto::tls::configured().map_err(|e| (1, e))?;
    }
    match strs.as_slice() {
        ["serve", "--config", path] => serve(PathBuf::from(path)).await,
        ["tls-check", "--config", path] => tls_check(PathBuf::from(path)).await,
        ["token", "create"] => {
            let t = config::generate_token();
            println!("token: {t}");
            println!("hash:  {}", config::hash_token(&t));
            Ok(())
        }
        ["version" | "--version" | "-v"] => {
            println!("actp-relay {VERSION}");
            Ok(())
        }
        _ => {
            print!("{USAGE}");
            Err((2, String::new()))
        }
    }
}

async fn serve(path: PathBuf) -> Result<(), (i32, String)> {
    let fail = |e: String| (1, e);
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();
    actp_proto::tls::init().map_err(fail)?;
    let cfg = Config::load(&path).map_err(fail)?;
    let tls = actp_relay::tls::server_config(&cfg).map_err(|e| fail(e.to_string()))?;
    if cfg.admin_tokens.is_empty() {
        tracing::warn!("no admin tokens: the machine list and the org-wide stop cannot be used");
    }
    let listener = tokio::net::TcpListener::bind(&cfg.listen)
        .await
        .map_err(|e| fail(format!("listen {}: {e}", cfg.listen)))?;
    let listen = cfg.listen.clone();
    let relay = actp_relay::Relay::new(cfg).map_err(|e| fail(e.to_string()))?;
    let stop = CancellationToken::new();
    let task = {
        let (relay, stop) = (relay.clone(), stop.clone());
        tokio::spawn(async move { relay.serve(listener, tls, stop).await })
    };
    tracing::info!(addr = %listen, version = VERSION, "actp relay listening");
    #[cfg(unix)]
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| fail(e.to_string()))?;
    loop {
        #[cfg(unix)]
        let reload = hup.recv();
        #[cfg(not(unix))]
        let reload = std::future::pending::<Option<()>>();
        tokio::select! {
            _ = shutdown_signal() => break,
            _ = reload => {
                // Blocked machines, admin tokens, limits, device roots and CRLs.
                match Config::load(&path).and_then(|c| {
                    let tls = actp_relay::tls::server_config(&c).map_err(|e| e.to_string())?;
                    Ok((c, tls))
                }) {
                    Ok((c, tls)) => {
                        if c.listen != listen {
                            tracing::warn!("a new listen address needs a restart");
                        }
                        relay.reload(c, tls);
                    }
                    Err(e) => tracing::error!(error = %e, "reload failed, keeping the old configuration"),
                }
            }
        }
    }
    tracing::info!("stopping");
    stop.cancel();
    let _ = task.await;
    Ok(())
}

/// One TLS handshake to each upstream the relay's config reaches (the
/// issuer, when configured), with the configuration the relay ships; exits
/// 1 when one fails under the key exchange policy.
async fn tls_check(path: PathBuf) -> Result<(), (i32, String)> {
    let cfg = Config::load(&path).map_err(|e| (1, e))?;
    let configured = actp_proto::tls::configured().map_err(|e| (1, e))?;
    let mut upstreams = Vec::new();
    if let Some(i) = &cfg.issuer {
        upstreams.push(actp_relay::issuer::tls_check_target(i).map_err(|e| (1, e.to_string()))?);
    }
    let ok = tokio::task::spawn_blocking(move || {
        actp_proto::tls::check(configured, &upstreams, &mut std::io::stdout().lock())
    })
    .await
    .map_err(|e| (1, e.to_string()))?
    .map_err(|e| (1, e.to_string()))?;
    if ok { Ok(()) } else { Err((1, String::new())) }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
