use std::sync::Mutex;

use chrono::{DateTime, Utc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitBreakerState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug)]
struct BreakerInner {
    consecutive_failures: u8,
    opened_at_unix: Option<i64>,
}

/// Tier 2 external verifier Circuit Breaker (`AD-05` — opens after 3 consecutive failures).
pub struct Tier2CircuitBreaker {
    failure_threshold: u8,
    cooldown_seconds: i64,
    inner: Mutex<BreakerInner>,
}

impl Tier2CircuitBreaker {
    #[must_use]
    pub fn new(failure_threshold: u8, cooldown_seconds: i64) -> Self {
        Self {
            failure_threshold: failure_threshold.clamp(1, 10),
            cooldown_seconds: cooldown_seconds.clamp(5, 600),
            inner: Mutex::new(BreakerInner {
                consecutive_failures: 0,
                opened_at_unix: None,
            }),
        }
    }

    #[must_use]
    pub fn state(&self, now: DateTime<Utc>) -> CircuitBreakerState {
        let Ok(guard) = self.inner.lock() else {
            return CircuitBreakerState::Open;
        };
        match guard.opened_at_unix {
            None => CircuitBreakerState::Closed,
            Some(opened_ts)
                if now.timestamp().saturating_sub(opened_ts) >= self.cooldown_seconds =>
            {
                CircuitBreakerState::HalfOpen
            }
            Some(_) => CircuitBreakerState::Open,
        }
    }

    #[must_use]
    pub fn allow_call(&self, now: DateTime<Utc>) -> bool {
        !matches!(self.state(now), CircuitBreakerState::Open)
    }

    pub fn record_success(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.consecutive_failures = 0;
            guard.opened_at_unix = None;
        }
    }

    pub fn record_failure(&self, now: DateTime<Utc>, dynamic_threshold: u8) {
        let threshold = dynamic_threshold.clamp(1, 10).min(self.failure_threshold);
        if let Ok(mut guard) = self.inner.lock() {
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
            if guard.consecutive_failures >= threshold {
                guard.opened_at_unix = Some(now.timestamp());
            }
        }
    }
}
