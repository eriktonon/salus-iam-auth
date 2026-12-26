use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use kernel_types::KernelError;
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Generates a 6-digit RFC 6238 TOTP code (`HMAC-SHA256`, 30-second time step).
pub fn generate_totp_code_6(
    secret: &[u8],
    at: DateTime<Utc>,
    step_offset: i64,
) -> Result<String, KernelError> {
    if secret.len() < 16 {
        return Err(KernelError::validation("TOTP secret must be >= 16 bytes"));
    }
    let step = (at.timestamp() / 30).saturating_add(step_offset);
    let counter_be = u64::try_from(step.max(0)).unwrap_or(0).to_be_bytes();

    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| KernelError::Internal(format!("totp hmac init: {e}")))?;
    mac.update(&counter_be);
    let hash = mac.finalize().into_bytes();

    let offset = usize::from(hash[31] & 0x0f);
    let binary = ((u32::from(hash[offset] & 0x7f)) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    let digits = binary % 1_000_000;
    Ok(format!("{digits:06}"))
}

/// Verifies a 6-digit TOTP code across `[-1, 0, +1]` 30-second windows in constant time,
/// returning the matched monotonic 30-second time-step counter for RFC 6238 §5.2 anti-replay (`F-15`).
pub fn verify_totp_code_6_returning_step(
    secret: &[u8],
    code: &str,
    now: DateTime<Utc>,
) -> Result<Option<i64>, KernelError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let base_step = now.timestamp() / 30;
    let mut matched = 0_u8;
    let mut matched_step = 0_i64;
    for offset in [-1_i64, 0, 1] {
        let candidate = generate_totp_code_6(secret, now, offset)?;
        let eq: u8 = candidate.as_bytes().ct_eq(code.as_bytes()).unwrap_u8();
        let step = base_step.saturating_add(offset);
        if eq == 1 {
            matched_step = step;
        }
        matched |= eq;
    }
    if matched == 1 {
        Ok(Some(matched_step))
    } else {
        Ok(None)
    }
}

/// Verifies a 6-digit TOTP code across `[-1, 0, +1]` 30-second windows in constant time.
pub fn verify_totp_code_6(
    secret: &[u8],
    code: &str,
    now: DateTime<Utc>,
) -> Result<bool, KernelError> {
    Ok(verify_totp_code_6_returning_step(secret, code, now)?.is_some())
}
