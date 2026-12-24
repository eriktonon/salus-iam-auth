use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::{ClientConfig, RootCertStore, ServerConfig, version};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::domain::error::PqcError;

/// Builds a `rustls >= 0.23.46` (`aws-lc-rs`) CryptoProvider enforcing TLS 1.3 `X25519MLKEM768`.
#[must_use]
pub fn build_pqc_crypto_provider(strict_pqc: bool) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = if strict_pqc {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![kx_group::X25519MLKEM768, kx_group::X25519]
    };
    provider
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` preferring or strictly enforcing `X25519MLKEM768`.
pub fn build_pqc_tls_client_config(
    extra_ca_pem: Option<&[u8]>,
    strict_pqc: bool,
) -> Result<ClientConfig, PqcError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(pem) = extra_ca_pem {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| PqcError::TlsConfig(format!("failed to parse CA PEM: {e}")))?;
        if certs.is_empty() {
            return Err(PqcError::TlsConfig(
                "provided CA bundle contained zero certificates".to_owned(),
            ));
        }
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(PqcError::TlsConfig(
                "failed to add any certificate from CA bundle".to_owned(),
            ));
        }
    }

    let provider = Arc::new(build_pqc_crypto_provider(strict_pqc));
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|e| PqcError::TlsConfig(format!("TLS 1.3 client config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth()
        .pipe_ok()
}

/// Builds a TLS 1.3-only `rustls::ServerConfig` enforcing `X25519MLKEM768` via `aws-lc-rs`.
pub fn build_pqc_tls_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    strict_pqc: bool,
) -> Result<ServerConfig, PqcError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| PqcError::TlsConfig(format!("failed to parse server cert PEM: {e}")))?;
    if certs.is_empty() {
        return Err(PqcError::TlsConfig(
            "server certificate PEM contained zero certs".to_owned(),
        ));
    }

    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| PqcError::TlsConfig(format!("failed to parse server key PEM: {e}")))?;

    let provider = Arc::new(build_pqc_crypto_provider(strict_pqc));
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|e| PqcError::TlsConfig(format!("TLS 1.3 server config error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| PqcError::TlsConfig(format!("invalid server cert/key pair: {e}")))
}

trait PipeOk: Sized {
    fn pipe_ok(self) -> Result<Self, PqcError> {
        Ok(self)
    }
}

impl PipeOk for ClientConfig {}
