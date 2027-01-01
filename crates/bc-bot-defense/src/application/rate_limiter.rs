use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId};

use crate::domain::models::TenantRiskPolicy;
pub use crate::domain::ports::{RateEvaluation, RateLimiterPort};

#[derive(Debug, Clone)]
struct BucketEntry {
    tokens: f64,
    last_refill_ms: i64,
    window_hits: u32,
    window_started_ms: i64,
}

/// Tier 0 sliding-window token-bucket rate limiter & risk scorer (`AD-05`, `F-17` bounded RAM `< 0.1 ms`).
pub struct SlidingWindowRateLimiter {
    buckets: Mutex<HashMap<String, BucketEntry>>,
    max_tracked_keys: usize,
}

impl Default for SlidingWindowRateLimiter {
    fn default() -> Self {
        Self::new(65_536)
    }
}

impl SlidingWindowRateLimiter {
    #[must_use]
    pub fn new(max_tracked_keys: usize) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_tracked_keys: max_tracked_keys.max(1),
        }
    }

    pub fn evaluate_and_consume(
        &self,
        tenant_id: TenantId,
        client_ip: IpAddr,
        identifier_sha256: Option<&str>,
        tls_pqc_negotiated: bool,
        policy: &TenantRiskPolicy,
        now: DateTime<Utc>,
    ) -> Result<RateEvaluation, KernelError> {
        let now_ms = now.timestamp_millis();
        let window_ms = i64::try_from(policy.tier0_window_seconds.max(5).saturating_mul(1000))
            .unwrap_or(60_000);
        let ip_key = format!("ip:{tenant_id}:{}", normalize_ip_or_v6_subnet(client_ip));

        let mut guard = self
            .buckets
            .lock()
            .map_err(|_| KernelError::Internal("rate limiter mutex poisoned".to_owned()))?;

        ensure_capacity_for_key(
            &mut guard,
            &ip_key,
            self.max_tracked_keys,
            window_ms,
            now_ms,
        )?;
        let ip_cap = f64::from(policy.tier0_ip_rps_limit.max(1));
        let (ip_ok, ip_utilization) =
            consume_bucket(&mut guard, ip_key, ip_cap, ip_cap, window_ms, now_ms);
        if !ip_ok {
            return Ok(RateEvaluation {
                allowed_within_budget: false,
                computed_risk_score: 100,
            });
        }

        let mut id_utilization = 0.0_f64;
        if let Some(id_hash) = identifier_sha256 {
            let id_key = format!("id:{tenant_id}:{id_hash}");
            ensure_capacity_for_key(
                &mut guard,
                &id_key,
                self.max_tracked_keys,
                window_ms,
                now_ms,
            )?;
            let burst_cap = f64::from(policy.tier0_identifier_burst_limit.max(1));
            let refill_per_sec =
                (burst_cap / (policy.tier0_window_seconds.max(5) as f64)).max(0.05);
            let (id_ok, util) = consume_bucket(
                &mut guard,
                id_key,
                burst_cap,
                refill_per_sec,
                window_ms,
                now_ms,
            );
            if !id_ok {
                return Ok(RateEvaluation {
                    allowed_within_budget: false,
                    computed_risk_score: 100,
                });
            }
            id_utilization = util;
        }

        Ok(RateEvaluation {
            allowed_within_budget: true,
            computed_risk_score: compute_tier0_risk_score(
                policy.require_pqc_tls_signal,
                tls_pqc_negotiated,
                ip_utilization,
                id_utilization,
            ),
        })
    }
}

#[async_trait]
impl RateLimiterPort for SlidingWindowRateLimiter {
    async fn evaluate_and_consume(
        &self,
        tenant_id: TenantId,
        client_ip: IpAddr,
        identifier_sha256: Option<&str>,
        tls_pqc_negotiated: bool,
        policy: &TenantRiskPolicy,
        now: DateTime<Utc>,
    ) -> Result<RateEvaluation, KernelError> {
        Self::evaluate_and_consume(
            self,
            tenant_id,
            client_ip,
            identifier_sha256,
            tls_pqc_negotiated,
            policy,
            now,
        )
    }
}

/// Cloneable shared-memory distributed rate limiter handle allowing multiple in-process
/// `IamAppState` / `BotDefenseService` replicas to enforce a single deterministic rate ceiling.
#[derive(Clone)]
pub struct SharedMemoryDistributedRateLimiter {
    inner: Arc<SlidingWindowRateLimiter>,
}

impl Default for SharedMemoryDistributedRateLimiter {
    fn default() -> Self {
        Self::new(65_536)
    }
}

impl SharedMemoryDistributedRateLimiter {
    #[must_use]
    pub fn new(max_tracked_keys: usize) -> Self {
        Self {
            inner: Arc::new(SlidingWindowRateLimiter::new(max_tracked_keys)),
        }
    }

    #[must_use]
    pub const fn from_arc(inner: Arc<SlidingWindowRateLimiter>) -> Self {
        Self { inner }
    }

    #[must_use]
    pub fn as_arc(&self) -> Arc<SlidingWindowRateLimiter> {
        self.inner.clone()
    }
}

#[async_trait]
impl RateLimiterPort for SharedMemoryDistributedRateLimiter {
    async fn evaluate_and_consume(
        &self,
        tenant_id: TenantId,
        client_ip: IpAddr,
        identifier_sha256: Option<&str>,
        tls_pqc_negotiated: bool,
        policy: &TenantRiskPolicy,
        now: DateTime<Utc>,
    ) -> Result<RateEvaluation, KernelError> {
        self.inner.evaluate_and_consume(
            tenant_id,
            client_ip,
            identifier_sha256,
            tls_pqc_negotiated,
            policy,
            now,
        )
    }
}

pub(crate) fn compute_tier0_risk_score(
    require_pqc_tls_signal: bool,
    tls_pqc_negotiated: bool,
    ip_utilization: f64,
    id_utilization: f64,
) -> u8 {
    let mut score: u16 = 0;
    if require_pqc_tls_signal && !tls_pqc_negotiated {
        score = score.saturating_add(35);
    }
    if ip_utilization > 0.60 {
        score = score.saturating_add(25);
    }
    if id_utilization > 0.50 {
        score = score.saturating_add(35);
    }
    if id_utilization > 0.80 {
        score = score.saturating_add(25);
    }
    u8::try_from(score.min(100)).unwrap_or(100)
}

fn ensure_capacity_for_key(
    map: &mut HashMap<String, BucketEntry>,
    key: &str,
    max_tracked_keys: usize,
    window_ms: i64,
    now_ms: i64,
) -> Result<(), KernelError> {
    if map.contains_key(key) {
        return Ok(());
    }
    if map.len() >= max_tracked_keys {
        map.retain(|_, b| now_ms.saturating_sub(b.window_started_ms) < window_ms);
    }
    if map.len() >= max_tracked_keys {
        return Err(KernelError::RateLimited(
            "BotDefensePort Tier 0 rate limiter tracking capacity exhausted".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn normalize_ip_or_v6_subnet(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segs[0], segs[1], segs[2], segs[3]
            )
        }
    }
}

fn consume_bucket(
    map: &mut HashMap<String, BucketEntry>,
    key: String,
    capacity: f64,
    refill_per_sec: f64,
    window_ms: i64,
    now_ms: i64,
) -> (bool, f64) {
    let entry = map.entry(key).or_insert(BucketEntry {
        tokens: capacity,
        last_refill_ms: now_ms,
        window_hits: 0,
        window_started_ms: now_ms,
    });

    let elapsed_secs = ((now_ms - entry.last_refill_ms).max(0) as f64) / 1000.0;
    entry.tokens = (entry.tokens + elapsed_secs * refill_per_sec).min(capacity);
    entry.last_refill_ms = now_ms;

    if now_ms.saturating_sub(entry.window_started_ms) >= window_ms {
        entry.window_started_ms = now_ms;
        entry.window_hits = 0;
    }

    if entry.tokens < 1.0 {
        return (false, 1.0);
    }

    entry.tokens -= 1.0;
    entry.window_hits = entry.window_hits.saturating_add(1);
    let utilization = (1.0 - (entry.tokens / capacity)).clamp(0.0, 1.0);
    (true, utilization)
}
