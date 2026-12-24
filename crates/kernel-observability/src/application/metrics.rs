use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Lock-free Prometheus metrics registry (`ARCHITECTURE-SPINE.md` Build to Manage `:8462/metrics`).
#[derive(Debug, Default)]
pub struct PrometheusMetricsRegistry {
    pub pqc_kat_verified: AtomicBool,
    pub db_pool_active: AtomicU64,
    pub db_pool_idle: AtomicU64,
    pub argon2_semaphore_available: AtomicU64,
    pub argon2_semaphore_rejected_total: AtomicU64,
    pub bot_defense_allow_total: AtomicU64,
    pub bot_defense_elevate_total: AtomicU64,
    pub bot_defense_block_total: AtomicU64,
    pub authz_zookie_lag: AtomicU64,
    pub outbox_pending_events: AtomicU64,
    pub worm_anchors_sealed_total: AtomicU64,
}

impl PrometheusMetricsRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pqc_kat_verified: AtomicBool::new(false),
            db_pool_active: AtomicU64::new(0),
            db_pool_idle: AtomicU64::new(0),
            argon2_semaphore_available: AtomicU64::new(8),
            argon2_semaphore_rejected_total: AtomicU64::new(0),
            bot_defense_allow_total: AtomicU64::new(0),
            bot_defense_elevate_total: AtomicU64::new(0),
            bot_defense_block_total: AtomicU64::new(0),
            authz_zookie_lag: AtomicU64::new(0),
            outbox_pending_events: AtomicU64::new(0),
            worm_anchors_sealed_total: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn render_prometheus_text(&self) -> String {
        let kat = u8::from(self.pqc_kat_verified.load(Ordering::Relaxed));
        format!(
            "# TYPE iam_pqc_kat_verified gauge\n\
             iam_pqc_kat_verified {kat}\n\
             # TYPE iam_db_pool_connections_active gauge\n\
             iam_db_pool_connections_active {}\n\
             # TYPE iam_db_pool_connections_idle gauge\n\
             iam_db_pool_connections_idle {}\n\
             # TYPE iam_argon2_semaphore_available gauge\n\
             iam_argon2_semaphore_available {}\n\
             # TYPE iam_argon2_semaphore_rejected_total counter\n\
             iam_argon2_semaphore_rejected_total {}\n\
             # TYPE iam_bot_defense_decisions_total counter\n\
             iam_bot_defense_decisions_total{{verdict=\"allow\"}} {}\n\
             iam_bot_defense_decisions_total{{verdict=\"elevate\"}} {}\n\
             iam_bot_defense_decisions_total{{verdict=\"block\"}} {}\n\
             # TYPE iam_authz_zookie_lag gauge\n\
             iam_authz_zookie_lag {}\n\
             # TYPE iam_outbox_pending_events gauge\n\
             iam_outbox_pending_events {}\n\
             # TYPE iam_worm_anchors_sealed_total counter\n\
             iam_worm_anchors_sealed_total {}\n",
            self.db_pool_active.load(Ordering::Relaxed),
            self.db_pool_idle.load(Ordering::Relaxed),
            self.argon2_semaphore_available.load(Ordering::Relaxed),
            self.argon2_semaphore_rejected_total.load(Ordering::Relaxed),
            self.bot_defense_allow_total.load(Ordering::Relaxed),
            self.bot_defense_elevate_total.load(Ordering::Relaxed),
            self.bot_defense_block_total.load(Ordering::Relaxed),
            self.authz_zookie_lag.load(Ordering::Relaxed),
            self.outbox_pending_events.load(Ordering::Relaxed),
            self.worm_anchors_sealed_total.load(Ordering::Relaxed),
        )
    }
}
