//! Pure-Rust native TLS 1.3/1.2 listener powered by `rustls` + `tokio-rustls` (ring provider,
//! zero OpenSSL, zero `unsafe`).
//!
//! Preserves [`axum::extract::ConnectInfo<SocketAddr>`] on every accepted TLS connection so
//! GCRA rate limiting, trusted-proxy CIDR resolution, and audit logs see the true peer IP,
//! enforces a bounded handshake timeout, and drains in-flight connections cleanly on shutdown.

use std::fs::File;
use std::future::Future;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;

/// Maximum time allowed for a client TLS handshake before dropping the connection.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time allowed for in-flight HTTPS requests to finish during graceful shutdown.
const TLS_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Load a PEM certificate chain and private key into a hardened [`rustls::ServerConfig`].
///
/// Uses the pure-Rust `ring` crypto provider explicitly and enables ALPN for HTTP/2 and HTTP/1.1.
///
/// # Errors
/// Returns a sanitized error message (never leaking key material) if either file is unreadable,
/// contains no certificate or private key, or the key does not match the certificate chain.
pub fn load_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let cert_file =
        File::open(cert_path).map_err(|_| "failed to open TLS certificate file".to_owned())?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "failed to parse PEM certificate chain".to_owned())?;
    if certs.is_empty() {
        return Err("TLS certificate file contains no PEM certificates".to_owned());
    }

    let key_file =
        File::open(key_path).map_err(|_| "failed to open TLS private key file".to_owned())?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| "failed to parse PEM private key".to_owned())?
        .ok_or_else(|| "TLS private key file contains no PEM private key".to_owned())?;

    // Workspace intentionally standardizes on the `ring` provider (no OpenSSL / aws-lc-rs CMake).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "failed to configure TLS protocol versions".to_owned())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| "TLS certificate and private key mismatch or invalid".to_owned())?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Serve `router` over native `rustls` TLS on `listener` until `shutdown` resolves, then drain
/// active connections cleanly within [`TLS_DRAIN_TIMEOUT`].
///
/// # Errors
/// Returns an [`std::io::Error`] only on fatal listener accept errors.
pub async fn serve_tls_with_shutdown<F>(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    router: Router,
    shutdown: F,
) -> Result<(), std::io::Error>
where
    F: Future<Output = ()> + Send + 'static,
{
    let acceptor = TlsAcceptor::from(tls_config);
    let active = Arc::new(AtomicUsize::new(0));
    let drained = Arc::new(Notify::new());
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "TLS TCP accept error");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let router = router.clone();
                let active = Arc::clone(&active);
                let drained = Arc::clone(&drained);
                active.fetch_add(1, Ordering::AcqRel);

                tokio::spawn(async move {
                    let _guard = ActiveConnGuard { active, drained };
                    let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp_stream)).await
                    else {
                        return;
                    };

                    let io = TokioIo::new(tls_stream);
                    let service = router.map_request(move |mut req: Request<Incoming>| {
                        req.extensions_mut().insert(ConnectInfo(peer_addr));
                        req
                    });
                    let hyper_service = TowerToHyperService::new(service);
                    let builder = AutoConnBuilder::new(TokioExecutor::new());
                    let _ = builder.serve_connection(io, hyper_service).await;
                });
            }
        }
    }

    // Wait for in-flight TLS connections to drain up to TLS_DRAIN_TIMEOUT.
    if active.load(Ordering::Acquire) > 0 {
        let _ = tokio::time::timeout(TLS_DRAIN_TIMEOUT, async {
            while active.load(Ordering::Acquire) > 0 {
                drained.notified().await;
            }
        })
        .await;
    }

    Ok(())
}

struct ActiveConnGuard {
    active: Arc<AtomicUsize>,
    drained: Arc<Notify>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drained.notify_waiters();
        }
    }
}
