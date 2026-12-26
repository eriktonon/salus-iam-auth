#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::axum_error::HttpApiError;
pub use adapters::correlation::{
    CORRELATION_ID_HEADER, TRACEPARENT_HEADER, TransportTlsActive, correlation_middleware,
    should_emit_hsts,
};
pub use adapters::tracing_init::{LogFormat, init_json_tracing, resolve_tracing_config};
pub use application::metrics::{
    AUTHZ_CHECK_HISTOGRAM_BUCKETS_SECS, AuthzDurationHistogram, PrometheusMetricsRegistry,
};
pub use domain::probes::{HealthResponse, ReadyResponse};
pub use domain::trace::{RequestTraceContext, generate_traceparent, is_valid_traceparent};
