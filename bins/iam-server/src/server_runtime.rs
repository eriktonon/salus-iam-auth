use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use hyper_util::service::TowerToHyperService;
use kernel_observability::TransportTlsActive;
use kernel_pqc::build_pqc_tls_server_config;
use kernel_types::KernelError;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceBuilder;

use crate::auth_extract::PeerClientIp;

/// Loads an optional TLS 1.3 `X25519MLKEM768` (`aws-lc-rs`) acceptor when certificate & key paths exist.
pub fn load_optional_pqc_tls_acceptor(
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> Result<Option<TlsAcceptor>, KernelError> {
    let (Some(cp), Some(kp)) = (cert_path, key_path) else {
        return Ok(None);
    };
    let cert_pem = std::fs::read(cp)
        .map_err(|e| KernelError::Internal(format!("failed reading TLS cert '{cp}': {e}")))?;
    let key_pem = std::fs::read(kp)
        .map_err(|e| KernelError::Internal(format!("failed reading TLS key '{kp}': {e}")))?;

    let tls_cfg = build_pqc_tls_server_config(&cert_pem, &key_pem, false)
        .map_err(|e| KernelError::Internal(format!("PQC TLS server config failed: {e}")))?;
    Ok(Some(TlsAcceptor::from(Arc::new(tls_cfg))))
}

/// Serves an Axum HTTP/1.1 + HTTP/2 router over either TLS 1.3 `X25519MLKEM768` (with 5s handshake timeout)
/// or loopback TCP, injecting `PeerClientIp` and `TransportTlsActive` into request extensions (`[F-05]`, `[F-21]`).
pub async fn serve_router_auto(
    listener: TcpListener,
    router: Router,
    tls_acceptor: Option<TlsAcceptor>,
) -> Result<(), KernelError> {
    loop {
        let (tcp_stream, remote_addr) = listener
            .accept()
            .await
            .map_err(|e| KernelError::Internal(format!("tcp accept failed: {e}")))?;
        let app = router.clone();
        let acceptor = tls_acceptor.clone();
        let peer_ip = PeerClientIp(remote_addr.ip());
        let tls_active = TransportTlsActive(acceptor.is_some());
        tokio::spawn(async move {
            let svc_with_peer = ServiceBuilder::new()
                .map_request(move |mut req: http::Request<_>| {
                    req.extensions_mut().insert(peer_ip);
                    req.extensions_mut().insert(tls_active);
                    req
                })
                .service(app);
            let hyper_svc = TowerToHyperService::new(svc_with_peer);
            let builder = AutoConnBuilder::new(TokioExecutor::new());
            if let Some(tls) = acceptor {
                match tokio::time::timeout(Duration::from_secs(5), tls.accept(tcp_stream)).await {
                    Ok(Ok(tls_stream)) => {
                        let io = TokioIo::new(tls_stream);
                        if let Err(err) = builder.serve_connection(io, hyper_svc).await {
                            tracing::debug!(%remote_addr, error = %err, "TLS connection closed");
                        }
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(%remote_addr, error = %err, "TLS 1.3 X25519MLKEM768 handshake rejected");
                    }
                    Err(_) => {
                        tracing::warn!(%remote_addr, "TLS 1.3 handshake timed out after 5s");
                    }
                }
            } else {
                let io = TokioIo::new(tcp_stream);
                if let Err(err) = builder.serve_connection(io, hyper_svc).await {
                    tracing::debug!(%remote_addr, error = %err, "TCP connection closed");
                }
            }
        });
    }
}
