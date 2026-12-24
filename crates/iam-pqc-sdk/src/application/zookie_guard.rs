use kernel_types::{KernelError, Zookie};

pub const AUTHZ_ZOOKIE_HEADER: &str = "x-authz-zookie";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CausalReadRoute {
    /// Local LRU replica cache is `>= required_zookie`; safe to serve in `< 0.5 ms`.
    ServeFromReplicaCache,
    /// Replica cache lags behind `required_zookie`; must bypass cache to primary PG16 (`AD-08` New Enemy mitigation).
    BypassCacheReadPrimary,
}

/// Lightweight Zanzibar `Zookie` causal consistency helper for SDK consumers (`AD-08`).
pub struct ZookieConsistencyHelper;

impl ZookieConsistencyHelper {
    pub fn parse_header_value(raw_header: Option<&str>) -> Result<Option<Zookie>, KernelError> {
        match raw_header {
            None => Ok(None),
            Some(s) if s.trim().is_empty() => Ok(None),
            Some(s) => Zookie::parse_decimal(s).map(Some),
        }
    }

    #[must_use]
    pub fn format_header_value(zookie: Zookie) -> String {
        zookie.to_string()
    }

    #[must_use]
    pub const fn decide_read_route(
        local_cache_zookie: Zookie,
        at_least_as_fresh: Option<Zookie>,
    ) -> CausalReadRoute {
        match at_least_as_fresh {
            None => CausalReadRoute::ServeFromReplicaCache,
            Some(req) if local_cache_zookie.is_at_least_as_fresh(req) => {
                CausalReadRoute::ServeFromReplicaCache
            }
            Some(_) => CausalReadRoute::BypassCacheReadPrimary,
        }
    }
}
