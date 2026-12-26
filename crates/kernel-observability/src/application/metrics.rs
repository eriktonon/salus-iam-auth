use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Fixed sub-millisecond & millisecond latency buckets (`AD-08` Zanzibar `< 2.0 ms` p95 SLO).
pub const AUTHZ_CHECK_HISTOGRAM_BUCKETS_SECS: [f64; 9] = [
    0.000_25, 0.000_5, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1,
];

/// Lock-free fixed-bucket Prometheus histogram for `iam_authz_check_duration_seconds`.
#[derive(Debug, Default)]
pub struct AuthzDurationHistogram {
    buckets: [AtomicU64; 9],
    count: AtomicU64,
    sum_nanos: AtomicU64,
}

impl AuthzDurationHistogram {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            count: AtomicU64::new(0),
            sum_nanos: AtomicU64::new(0),
        }
    }

    pub fn observe_seconds(&self, duration_secs: f64) {
        let clamped = if duration_secs.is_finite() && duration_secs >= 0.0 {
            duration_secs
        } else {
            0.0
        };
        for (idx, upper_bound) in AUTHZ_CHECK_HISTOGRAM_BUCKETS_SECS.iter().enumerate() {
            if clamped <= *upper_bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        let nanos = (clamped * 1_000_000_000.0) as u64;
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
    }

    pub fn render_into(&self, out: &mut String, path_label: &str) {
        for (idx, upper_bound) in AUTHZ_CHECK_HISTOGRAM_BUCKETS_SECS.iter().enumerate() {
            let val = self.buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "iam_authz_check_duration_seconds_bucket{{path=\"{path_label}\",le=\"{upper_bound}\"}} {val}"
            );
        }
        let total_count = self.count.load(Ordering::Relaxed);
        let sum_secs = self.sum_nanos.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        let _ = writeln!(
            out,
            "iam_authz_check_duration_seconds_bucket{{path=\"{path_label}\",le=\"+Inf\"}} {total_count}"
        );
        let _ = writeln!(
            out,
            "iam_authz_check_duration_seconds_sum{{path=\"{path_label}\"}} {sum_secs:.9}"
        );
        let _ = writeln!(
            out,
            "iam_authz_check_duration_seconds_count{{path=\"{path_label}\"}} {total_count}"
        );
    }
}

/// Lock-free Prometheus metrics registry (`ARCHITECTURE-SPINE.md` Build to Manage `:8462/metrics`).
#[derive(Debug, Default)]
pub struct PrometheusMetricsRegistry {
    pub pqc_kat_verified: AtomicBool,
    pub db_pool_active: AtomicU64,
    pub db_pool_idle: AtomicU64,
    pub db_pool_connections_wait_ms: AtomicU64,
    pub argon2_semaphore_available: AtomicU64,
    pub argon2_semaphore_rejected_total: AtomicU64,
    pub bot_defense_allow_total: AtomicU64,
    pub bot_defense_elevate_total: AtomicU64,
    pub bot_defense_block_total: AtomicU64,
    pub refresh_token_reuse_detected_total: AtomicU64,
    pub security_refresh_reuse_events_total: AtomicU64,
    pub tls_certificate_not_after_timestamp_seconds: AtomicU64,
    pub authz_zookie_lag: AtomicU64,
    pub authz_check_duration: AuthzDurationHistogram,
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
            db_pool_connections_wait_ms: AtomicU64::new(0),
            argon2_semaphore_available: AtomicU64::new(8),
            argon2_semaphore_rejected_total: AtomicU64::new(0),
            bot_defense_allow_total: AtomicU64::new(0),
            bot_defense_elevate_total: AtomicU64::new(0),
            bot_defense_block_total: AtomicU64::new(0),
            refresh_token_reuse_detected_total: AtomicU64::new(0),
            security_refresh_reuse_events_total: AtomicU64::new(0),
            tls_certificate_not_after_timestamp_seconds: AtomicU64::new(0),
            authz_zookie_lag: AtomicU64::new(0),
            authz_check_duration: AuthzDurationHistogram::new(),
            outbox_pending_events: AtomicU64::new(0),
            worm_anchors_sealed_total: AtomicU64::new(0),
        }
    }

    pub fn record_refresh_token_reuse_detected(&self) {
        self.refresh_token_reuse_detected_total
            .fetch_add(1, Ordering::Relaxed);
        self.security_refresh_reuse_events_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_authz_check_duration_seconds(&self, duration_secs: f64) {
        self.authz_check_duration.observe_seconds(duration_secs);
    }

    #[must_use]
    pub fn render_prometheus_text(&self) -> String {
        let kat = u8::from(self.pqc_kat_verified.load(Ordering::Relaxed));
        let mut out = format!(
            "# TYPE iam_pqc_kat_verified gauge\n\
             iam_pqc_kat_verified {kat}\n\
             # TYPE iam_db_pool_connections_active gauge\n\
             iam_db_pool_connections_active {}\n\
             # TYPE iam_db_pool_connections_idle gauge\n\
             iam_db_pool_connections_idle {}\n\
             # TYPE iam_db_pool_connections_wait_ms gauge\n\
             iam_db_pool_connections_wait_ms {}\n\
             # TYPE iam_argon2_semaphore_available gauge\n\
             iam_argon2_semaphore_available {}\n\
             # TYPE iam_argon2_semaphore_rejected_total counter\n\
             iam_argon2_semaphore_rejected_total {}\n\
             # TYPE iam_bot_defense_decisions_total counter\n\
             iam_bot_defense_decisions_total{{verdict=\"allow\"}} {}\n\
             iam_bot_defense_decisions_total{{verdict=\"elevate\"}} {}\n\
             iam_bot_defense_decisions_total{{verdict=\"block\"}} {}\n\
             # TYPE iam_refresh_token_reuse_detected_total counter\n\
             iam_refresh_token_reuse_detected_total {}\n\
             # TYPE iam_security_events_total counter\n\
             iam_security_events_total{{event=\"REFRESH_TOKEN_REUSE_DETECTED\"}} {}\n\
             # TYPE iam_tls_certificate_not_after_timestamp_seconds gauge\n\
             iam_tls_certificate_not_after_timestamp_seconds {}\n\
             # TYPE iam_authz_zookie_lag gauge\n\
             iam_authz_zookie_lag {}\n\
             # TYPE iam_outbox_pending_events gauge\n\
             iam_outbox_pending_events {}\n\
             # TYPE iam_worm_anchors_sealed_total counter\n\
             iam_worm_anchors_sealed_total {}\n\
             # TYPE iam_authz_check_duration_seconds histogram\n",
            self.db_pool_active.load(Ordering::Relaxed),
            self.db_pool_idle.load(Ordering::Relaxed),
            self.db_pool_connections_wait_ms.load(Ordering::Relaxed),
            self.argon2_semaphore_available.load(Ordering::Relaxed),
            self.argon2_semaphore_rejected_total.load(Ordering::Relaxed),
            self.bot_defense_allow_total.load(Ordering::Relaxed),
            self.bot_defense_elevate_total.load(Ordering::Relaxed),
            self.bot_defense_block_total.load(Ordering::Relaxed),
            self.refresh_token_reuse_detected_total
                .load(Ordering::Relaxed),
            self.security_refresh_reuse_events_total
                .load(Ordering::Relaxed),
            self.tls_certificate_not_after_timestamp_seconds
                .load(Ordering::Relaxed),
            self.authz_zookie_lag.load(Ordering::Relaxed),
            self.outbox_pending_events.load(Ordering::Relaxed),
            self.worm_anchors_sealed_total.load(Ordering::Relaxed),
        );
        self.authz_check_duration.render_into(&mut out, "check");
        out
    }
}
