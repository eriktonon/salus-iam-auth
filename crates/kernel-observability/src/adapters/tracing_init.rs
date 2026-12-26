use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Json,
    Pretty,
}

/// Resolves the effective workspace `EnvFilter` and `LogFormat` from `RUST_LOG`, `IAM_LOG_LEVEL` (default `"info"`),
/// and `IAM_LOG_FORMAT` (`"json"` vs. `"pretty"`).
#[must_use]
pub fn resolve_tracing_config<F>(default_filter: &str, lookup: F) -> (EnvFilter, LogFormat)
where
    F: Fn(&str) -> Option<String>,
{
    let format = match lookup("IAM_LOG_FORMAT")
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("pretty") => LogFormat::Pretty,
        _ => LogFormat::Json,
    };

    if let Some(rust_log) = lookup("RUST_LOG")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        && let Ok(parsed) = EnvFilter::try_new(&rust_log)
    {
        return (parsed, format);
    }

    let level = lookup("IAM_LOG_LEVEL")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if default_filter.contains('=')
                || matches!(
                    default_filter.trim().to_ascii_lowercase().as_str(),
                    "trace" | "debug" | "info" | "warn" | "error"
                )
            {
                default_filter.trim().to_owned()
            } else {
                "info".to_owned()
            }
        });

    let filter = EnvFilter::try_new(&level).unwrap_or_else(|_| EnvFilter::new("info"));
    (filter, format)
}

/// Initializes structured tracing honoring `IAM_LOG_LEVEL` (default `"info"`) across workspace crates
/// and `IAM_LOG_FORMAT` (`"json"` vs. `"pretty"`).
pub fn init_json_tracing(default_filter: &str) {
    let (filter, format) = resolve_tracing_config(default_filter, |k| std::env::var(k).ok());
    match format {
        LogFormat::Json => {
            let _ = tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .with_current_span(true)
                .try_init();
        }
        LogFormat::Pretty => {
            let _ = tracing_subscriber::fmt()
                .pretty()
                .with_env_filter(filter)
                .try_init();
        }
    }
}
