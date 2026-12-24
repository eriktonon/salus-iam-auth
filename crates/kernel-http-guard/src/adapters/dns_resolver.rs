use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use hickory_resolver::TokioResolver;
use ipnet::IpNet;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::domain::error::HttpGuardError;
use crate::domain::policy::{validate_public_wan_ip, validate_sovereign_lan_ip};

#[derive(Clone)]
pub enum DnsGuardMode {
    PublicWan,
    SovereignLan(Arc<Vec<IpNet>>),
}

/// DNS-pinning resolver backed by `hickory-resolver` validating every resolved IP before socket connect.
#[derive(Clone)]
pub struct GuardedDnsResolver {
    resolver: Arc<TokioResolver>,
    mode: DnsGuardMode,
}

impl GuardedDnsResolver {
    pub fn new(mode: DnsGuardMode) -> Result<Self, HttpGuardError> {
        let resolver = TokioResolver::builder_tokio()
            .map_err(|e| HttpGuardError::DnsResolution(format!("hickory init failed: {e}")))?
            .build()
            .map_err(|e| HttpGuardError::DnsResolution(format!("hickory build failed: {e}")))?;
        Ok(Self {
            resolver: Arc::new(resolver),
            mode,
        })
    }
}

impl Resolve for GuardedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = Arc::clone(&self.resolver);
        let mode = self.mode.clone();

        Box::pin(async move {
            let lookup = resolver.lookup_ip(name.as_str()).await.map_err(|e| {
                io::Error::other(format!(
                    "hickory DNS lookup failed for {}: {e}",
                    name.as_str()
                ))
            })?;

            let mut pinned: Vec<SocketAddr> = Vec::new();
            for ip in lookup.iter() {
                match &mode {
                    DnsGuardMode::PublicWan => {
                        validate_public_wan_ip(ip)
                            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                    }
                    DnsGuardMode::SovereignLan(allowlist) => {
                        validate_sovereign_lan_ip(ip, allowlist)
                            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                    }
                }
                pinned.push(SocketAddr::new(ip, 0));
            }

            if pinned.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("DNS returned zero addresses for {}", name.as_str()),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let addrs: Addrs = Box::new(pinned.into_iter());
            Ok(addrs)
        })
    }
}
