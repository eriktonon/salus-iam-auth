use kernel_pqc::fill_os_random;
use kernel_types::CorrelationId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTraceContext {
    pub correlation_id: CorrelationId,
    pub traceparent: String,
}

impl RequestTraceContext {
    #[must_use]
    pub fn fresh() -> Self {
        Self {
            correlation_id: CorrelationId::new(),
            traceparent: generate_traceparent(),
        }
    }
}

#[must_use]
pub fn generate_traceparent() -> String {
    let mut trace_id = [0u8; 16];
    let mut span_id = [0u8; 8];
    fill_os_random(&mut trace_id);
    fill_os_random(&mut span_id);
    if trace_id.iter().all(|b| *b == 0) {
        trace_id[15] = 1;
    }
    if span_id.iter().all(|b| *b == 0) {
        span_id[7] = 1;
    }
    format!("00-{}-{}-01", hex::encode(trace_id), hex::encode(span_id))
}

/// Validates W3C Trace Context v1 `00-<32-hex-trace-id>-<16-hex-span-id>-<2-hex-flags>`.
#[must_use]
pub fn is_valid_traceparent(raw: &str) -> bool {
    let parts: Vec<&str> = raw.split('-').collect();
    if parts.len() != 4 {
        return false;
    }
    let version_ok = parts[0] == "00";
    let trace_ok = parts[1].len() == 32
        && parts[1].bytes().all(|b| b.is_ascii_hexdigit())
        && parts[1].bytes().any(|b| b != b'0');
    let span_ok = parts[2].len() == 16
        && parts[2].bytes().all(|b| b.is_ascii_hexdigit())
        && parts[2].bytes().any(|b| b != b'0');
    let flags_ok = parts[3].len() == 2 && parts[3].bytes().all(|b| b.is_ascii_hexdigit());
    version_ok && trace_ok && span_ok && flags_ok
}
