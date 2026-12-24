use serde::{Deserialize, Serialize};

/// Non-anemic liveness probe (`openapi-v1.yaml#/components/schemas/HealthResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub pqc_kat_verified: bool,
    pub active_suites: Vec<String>,
}

impl HealthResponse {
    #[must_use]
    pub fn ok(
        version: impl Into<String>,
        pqc_kat_verified: bool,
        active_suites: Vec<String>,
    ) -> Self {
        Self {
            status: "ok".to_owned(),
            service: "sovereign-iam".to_owned(),
            version: version.into(),
            pqc_kat_verified,
            active_suites,
        }
    }
}

/// Non-anemic readiness probe (`openapi-v1.yaml#/components/schemas/ReadyResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyResponse {
    pub ready: bool,
    pub pqc_kat_verified: bool,
    pub postgres_ok: bool,
    pub vault_ok: bool,
    pub outbox_lag_events: u64,
}

impl ReadyResponse {
    #[must_use]
    pub const fn evaluate(
        pqc_kat_verified: bool,
        postgres_ok: bool,
        vault_ok: bool,
        outbox_lag_events: u64,
        max_outbox_lag: u64,
    ) -> Self {
        let ready =
            pqc_kat_verified && postgres_ok && vault_ok && outbox_lag_events <= max_outbox_lag;
        Self {
            ready,
            pqc_kat_verified,
            postgres_ok,
            vault_ok,
            outbox_lag_events,
        }
    }
}
