use tracing_subscriber::EnvFilter;

/// Initializes structured JSON tracing suitable for Wazuh SIEM / OTLP ingestion (`AD-10`).
pub fn init_json_tracing(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(true)
        .try_init();
}
