#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::axum_error::HttpApiError;
pub use adapters::correlation::{
    CORRELATION_ID_HEADER, TRACEPARENT_HEADER, correlation_middleware,
};
pub use adapters::tracing_init::init_json_tracing;
pub use application::metrics::PrometheusMetricsRegistry;
pub use domain::probes::{HealthResponse, ReadyResponse};
pub use domain::trace::{RequestTraceContext, generate_traceparent, is_valid_traceparent};
