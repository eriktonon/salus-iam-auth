/// Computes capped exponential backoff in seconds (`2^attempt` clamped to `[2, 1800]`).
#[must_use]
pub fn compute_backoff_seconds(attempt_count: i32) -> i64 {
    let shift = u32::try_from(attempt_count.clamp(1, 11)).unwrap_or(1);
    let raw = 1_i64.checked_shl(shift).unwrap_or(1800);
    raw.clamp(2, 1800)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_backoff_is_monotonic_and_capped() {
        assert_eq!(compute_backoff_seconds(1), 2);
        assert_eq!(compute_backoff_seconds(3), 8);
        assert_eq!(compute_backoff_seconds(20), 1800);
    }
}
