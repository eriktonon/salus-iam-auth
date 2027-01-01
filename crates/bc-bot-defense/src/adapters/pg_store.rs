use std::net::IpAddr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId, VaultRef};
use sqlx::PgPool;
use uuid::Uuid;

use crate::application::rate_limiter::{compute_tier0_risk_score, normalize_ip_or_v6_subnet};
use crate::domain::models::{
    DefenseMode, EnrolledDeviceKey, ExternalVerifierKind, TenantRiskPolicy, WanOutageFallback,
};
use crate::domain::ports::{
    ConsumeNonceRecord, DeviceKeyRegistryPort, NonceReplayStorePort, RateEvaluation,
    RateLimiterPort, RiskPolicyRepositoryPort,
};

/// PostgreSQL 16 persistence adapter for `schema: defense` (`V3__defense_nonces_and_attestations.sql`).
#[derive(Clone)]
pub struct PgDefenseRepository {
    pool: PgPool,
}

impl PgDefenseRepository {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn purge_expired_nonces(&self, limit: i64) -> Result<u64, KernelError> {
        let res = sqlx::query(
            r#"
            DELETE FROM defense.consumed_nonces
            WHERE id IN (
                SELECT id FROM defense.consumed_nonces
                WHERE expires_at <= NOW()
                ORDER BY expires_at ASC
                LIMIT $1
            )
            "#,
        )
        .bind(limit.clamp(1, 5000))
        .execute(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("purge_expired_nonces: {e}")))?;
        Ok(res.rows_affected())
    }
}

#[async_trait]
impl NonceReplayStorePort for PgDefenseRepository {
    async fn try_consume_once(&self, rec: ConsumeNonceRecord<'_>) -> Result<bool, KernelError> {
        let inserted: Option<Uuid> = sqlx::query_scalar(
            r#"
            INSERT INTO defense.consumed_nonces (
                id, tenant_id, nonce_jti_sha256, nonce_kind,
                protected_action, client_ip_hash, tls_pqc_negotiated,
                consumed_at, expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (tenant_id, nonce_jti_sha256) DO NOTHING
            RETURNING id
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(rec.tenant_id.into_uuid())
        .bind(rec.nonce_jti_sha256)
        .bind(rec.kind.as_str())
        .bind(rec.action.as_str())
        .bind(rec.client_ip_hash)
        .bind(rec.tls_pqc_negotiated)
        .bind(rec.now)
        .bind(rec.expires_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("consume_nonce: {e}")))?;

        Ok(inserted.is_some())
    }
}

#[derive(sqlx::FromRow)]
struct PgDeviceKeyRow {
    tenant_id: Uuid,
    key_id: String,
    attestation_kind: String,
    ed25519_pub_b64u: Option<String>,
    mldsa65_pub_b64u: Option<String>,
    public_key_thumbprint_sha256: String,
    status: String,
    expires_at: Option<DateTime<Utc>>,
}

impl PgDeviceKeyRow {
    fn into_domain(self) -> EnrolledDeviceKey {
        EnrolledDeviceKey {
            tenant_id: TenantId::from_uuid(self.tenant_id),
            key_id: self.key_id,
            attestation_kind: self.attestation_kind,
            ed25519_pub_b64u: self.ed25519_pub_b64u.unwrap_or_default(),
            mldsa65_pub_b64u: self.mldsa65_pub_b64u.unwrap_or_default(),
            thumbprint_sha256: self.public_key_thumbprint_sha256,
            active: self.status == "active",
            expires_at: self.expires_at,
        }
    }
}

#[async_trait]
impl DeviceKeyRegistryPort for PgDefenseRepository {
    async fn find_active_by_thumbprint(
        &self,
        tenant_id: TenantId,
        thumbprint_sha256: &str,
    ) -> Result<Option<EnrolledDeviceKey>, KernelError> {
        let row = sqlx::query_as::<_, PgDeviceKeyRow>(
            r#"
            SELECT tenant_id, key_id, attestation_kind, ed25519_pub_b64u, mldsa65_pub_b64u,
                   public_key_thumbprint_sha256, status, expires_at
            FROM defense.client_device_keys
            WHERE tenant_id = $1 AND public_key_thumbprint_sha256 = $2 AND status = 'active'
            "#,
        )
        .bind(tenant_id.into_uuid())
        .bind(thumbprint_sha256)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("find_active_by_thumbprint: {e}")))?;
        Ok(row.map(PgDeviceKeyRow::into_domain))
    }

    async fn find_active_by_key_id(
        &self,
        tenant_id: TenantId,
        key_id: &str,
    ) -> Result<Option<EnrolledDeviceKey>, KernelError> {
        let row = sqlx::query_as::<_, PgDeviceKeyRow>(
            r#"
            SELECT tenant_id, key_id, attestation_kind, ed25519_pub_b64u, mldsa65_pub_b64u,
                   public_key_thumbprint_sha256, status, expires_at
            FROM defense.client_device_keys
            WHERE tenant_id = $1 AND key_id = $2 AND status = 'active'
            "#,
        )
        .bind(tenant_id.into_uuid())
        .bind(key_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("find_active_by_key_id: {e}")))?;
        Ok(row.map(PgDeviceKeyRow::into_domain))
    }
}

#[derive(sqlx::FromRow)]
struct PgRiskPolicyRow {
    tenant_id: Uuid,
    defense_mode: String,
    tier0_ip_rps_limit: i32,
    tier0_identifier_burst_limit: i32,
    tier0_window_seconds: i32,
    tier1_elevation_score: i16,
    tier2_elevation_score: i16,
    require_pqc_tls_signal: bool,
    attestation_ttl_seconds: i16,
    external_verifier_kind: String,
    external_secret_vault_ref: Option<String>,
    external_timeout_ms: i16,
    circuit_breaker_failure_threshold: i16,
    wan_outage_fallback: String,
}

#[async_trait]
impl RiskPolicyRepositoryPort for PgDefenseRepository {
    async fn get_policy_or_default(
        &self,
        tenant_id: TenantId,
    ) -> Result<TenantRiskPolicy, KernelError> {
        let row = sqlx::query_as::<_, PgRiskPolicyRow>(
            r#"
            SELECT tenant_id, defense_mode, tier0_ip_rps_limit, tier0_identifier_burst_limit,
                   tier0_window_seconds, tier1_elevation_score, tier2_elevation_score,
                   require_pqc_tls_signal, attestation_ttl_seconds, external_verifier_kind,
                   external_secret_vault_ref, external_timeout_ms,
                   circuit_breaker_failure_threshold, wan_outage_fallback
            FROM defense.risk_policies
            WHERE tenant_id = $1
            "#,
        )
        .bind(tenant_id.into_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("get_policy_or_default: {e}")))?;

        let Some(r) = row else {
            return Ok(TenantRiskPolicy::sovereign_default(tenant_id));
        };

        let mode = match r.defense_mode.as_str() {
            "adaptive_wan_tier2_fallback" => DefenseMode::AdaptiveWanTier2Fallback,
            "strict_wan_fail_closed" => DefenseMode::StrictWanFailClosed,
            _ => DefenseMode::SovereignLanOffline,
        };
        let ext_kind = match r.external_verifier_kind.as_str() {
            "cloudflare_turnstile" => ExternalVerifierKind::CloudflareTurnstile,
            "hcaptcha_enterprise" => ExternalVerifierKind::HcaptchaEnterprise,
            "custom_http_verifier" => ExternalVerifierKind::CustomHttpVerifier,
            _ => ExternalVerifierKind::None,
        };
        let fallback = if r.wan_outage_fallback == "fail_closed" {
            WanOutageFallback::FailClosed
        } else {
            WanOutageFallback::FallbackToTier1
        };
        let vault_ref = r
            .external_secret_vault_ref
            .map(VaultRef::parse)
            .transpose()?;

        Ok(TenantRiskPolicy {
            tenant_id: TenantId::from_uuid(r.tenant_id),
            defense_mode: mode,
            tier0_ip_rps_limit: u32::try_from(r.tier0_ip_rps_limit.max(1)).unwrap_or(20),
            tier0_identifier_burst_limit: u32::try_from(r.tier0_identifier_burst_limit.max(1))
                .unwrap_or(5),
            tier0_window_seconds: u64::try_from(r.tier0_window_seconds.max(5)).unwrap_or(60),
            tier1_elevation_score: u8::try_from(r.tier1_elevation_score.clamp(1, 99)).unwrap_or(30),
            tier2_elevation_score: u8::try_from(r.tier2_elevation_score.clamp(2, 100))
                .unwrap_or(75),
            require_pqc_tls_signal: r.require_pqc_tls_signal,
            attestation_ttl_seconds: u16::try_from(r.attestation_ttl_seconds.clamp(15, 120))
                .unwrap_or(120),
            external_verifier_kind: ext_kind,
            external_secret_vault_ref: vault_ref,
            external_timeout_ms: u16::try_from(r.external_timeout_ms.clamp(200, 1500))
                .unwrap_or(1500),
            circuit_breaker_failure_threshold: u8::try_from(
                r.circuit_breaker_failure_threshold.clamp(1, 10),
            )
            .unwrap_or(3),
            wan_outage_fallback: fallback,
        })
    }
}

/// Multi-replica distributed sliding-window token-bucket rate limiter backed by
/// PostgreSQL 16 `UNLOGGED TABLE defense.distributed_rate_buckets` (`V11`).
/// Uses stateless `.persistent(false)` atomic `INSERT ... ON CONFLICT DO UPDATE`
/// queries so it operates safely behind `PgBouncer` in `pool_mode = transaction`.
#[derive(Clone)]
pub struct PostgresDistributedRateLimiter {
    pool: PgPool,
}

impl PostgresDistributedRateLimiter {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn purge_expired_rate_buckets(
        &self,
        stale_before_ms: i64,
        limit: i64,
    ) -> Result<u64, KernelError> {
        let res = sqlx::query(
            r#"
            DELETE FROM defense.distributed_rate_buckets
            WHERE bucket_key IN (
                SELECT bucket_key
                FROM defense.distributed_rate_buckets
                WHERE window_started_ms < $1
                ORDER BY window_started_ms ASC
                LIMIT $2
            )
            "#,
        )
        .persistent(false)
        .bind(stale_before_ms)
        .bind(limit.clamp(1, 10_000))
        .execute(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("purge_expired_rate_buckets: {e}")))?;
        Ok(res.rows_affected())
    }

    async fn consume_pg_bucket(
        &self,
        bucket_key: &str,
        capacity: f64,
        refill_per_sec: f64,
        window_ms: i64,
        now_ms: i64,
    ) -> Result<(bool, f64), KernelError> {
        let remaining: Option<f64> = sqlx::query_scalar(
            r#"
            INSERT INTO defense.distributed_rate_buckets AS b (
                bucket_key,
                window_started_ms,
                window_hits,
                tokens,
                last_refill_ms
            )
            VALUES ($1, $2, 1, GREATEST($3 - 1.0, 0.0), $2)
            ON CONFLICT (bucket_key) DO UPDATE SET
                window_started_ms = CASE
                    WHEN ($2 - b.window_started_ms) >= $5 THEN $2
                    ELSE b.window_started_ms
                END,
                window_hits = CASE
                    WHEN ($2 - b.window_started_ms) >= $5 THEN 1
                    ELSE LEAST(b.window_hits + 1, 2147483646)
                END,
                tokens = GREATEST(
                    LEAST(
                        $3,
                        b.tokens + (GREATEST($2 - b.last_refill_ms, 0)::DOUBLE PRECISION / 1000.0) * $4
                    ) - 1.0,
                    0.0
                ),
                last_refill_ms = $2
            WHERE LEAST(
                $3,
                b.tokens + (GREATEST($2 - b.last_refill_ms, 0)::DOUBLE PRECISION / 1000.0) * $4
            ) >= 1.0
            RETURNING tokens
            "#,
        )
        .persistent(false)
        .bind(bucket_key)
        .bind(now_ms)
        .bind(capacity)
        .bind(refill_per_sec)
        .bind(window_ms)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KernelError::Internal(format!("distributed_rate_bucket_upsert: {e}")))?;

        let Some(rem) = remaining else {
            return Ok((false, 1.0));
        };
        let utilization = (1.0 - (rem / capacity)).clamp(0.0, 1.0);
        Ok((true, utilization))
    }
}

#[async_trait]
impl RateLimiterPort for PostgresDistributedRateLimiter {
    async fn evaluate_and_consume(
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
        let ip_cap = f64::from(policy.tier0_ip_rps_limit.max(1));

        let (ip_ok, ip_utilization) = self
            .consume_pg_bucket(&ip_key, ip_cap, ip_cap, window_ms, now_ms)
            .await?;
        if !ip_ok {
            return Ok(RateEvaluation {
                allowed_within_budget: false,
                computed_risk_score: 100,
            });
        }

        let mut id_utilization = 0.0_f64;
        if let Some(id_hash) = identifier_sha256 {
            let id_key = format!("id:{tenant_id}:{id_hash}");
            let burst_cap = f64::from(policy.tier0_identifier_burst_limit.max(1));
            let refill_per_sec =
                (burst_cap / (policy.tier0_window_seconds.max(5) as f64)).max(0.05);
            let (id_ok, util) = self
                .consume_pg_bucket(&id_key, burst_cap, refill_per_sec, window_ms, now_ms)
                .await?;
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
