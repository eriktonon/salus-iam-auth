use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, TimeZone, Utc};
use hmac::{Hmac, Mac};
use kernel_pqc::fill_os_random;
use kernel_types::{KernelError, TenantId};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::domain::models::{BotAttestationTicket, DefenseTier, ProtectedAction};

type HmacSha256 = Hmac<Sha256>;

/// Hard ceiling (`125s`) on stateless challenge nonce TTL (`F-20`).
pub const MAX_STATELESS_NONCE_TTL_SECS: i64 = 125;

/// Stateless server-side `HMAC-SHA256` authority for Tier 0 nonces & `BotAttestationTicket`s (`AD-05`, `F-01`).
pub struct HmacChallengeAuthority {
    secret: Zeroizing<Vec<u8>>,
}

impl HmacChallengeAuthority {
    pub fn generate() -> Self {
        let mut key = Zeroizing::new(vec![0u8; 32]);
        fill_os_random(key.as_mut_slice());
        Self { secret: key }
    }

    pub fn from_secret(secret: &[u8]) -> Result<Self, KernelError> {
        if secret.len() < 32 {
            return Err(KernelError::validation(
                "BotDefense HMAC secret must be >= 32 bytes",
            ));
        }
        Ok(Self {
            secret: Zeroizing::new(secret.to_vec()),
        })
    }

    /// Generates `(nonce_b64u, hmac_tag_b64u)` bound to `(tenant_id, challenge_id, action, required_tier, exp_ts)` (`F-01`).
    pub fn issue_stateless_nonce(
        &self,
        tenant_id: TenantId,
        challenge_id: Uuid,
        action: ProtectedAction,
        required_tier: DefenseTier,
        expires_at: DateTime<Utc>,
    ) -> Result<(String, String), KernelError> {
        let mut raw_rand = [0u8; 24];
        fill_os_random(&mut raw_rand);
        let nonce_b64u = format!(
            "{}.{}.{}",
            expires_at.timestamp(),
            required_tier.as_str(),
            URL_SAFE_NO_PAD.encode(raw_rand)
        );
        let tag_b64u =
            self.compute_nonce_tag(tenant_id, challenge_id, action, required_tier, &nonce_b64u)?;
        Ok((nonce_b64u, tag_b64u))
    }

    /// Verifies `HMAC-SHA256` tag in `O(1)` constant time (`subtle::ConstantTimeEq`), `<= 125s` expiry ceiling (`F-20`),
    /// and enforces `proof_tier >= required_tier` so lower-tier proofs cannot satisfy elevated challenges (`F-01`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_stateless_nonce(
        &self,
        tenant_id: TenantId,
        challenge_id: Uuid,
        action: ProtectedAction,
        proof_tier: DefenseTier,
        nonce_b64u: &str,
        provided_tag_b64u: &str,
        now: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, KernelError> {
        let mut segs = nonce_b64u.split('.');
        let (Some(exp_str), Some(tier_str), Some(rand_part), None) =
            (segs.next(), segs.next(), segs.next(), segs.next())
        else {
            return Err(KernelError::Unauthorized(
                "malformed challenge nonce".to_owned(),
            ));
        };
        if rand_part.is_empty() {
            return Err(KernelError::Unauthorized(
                "malformed challenge nonce entropy".to_owned(),
            ));
        }
        let exp_ts: i64 = exp_str
            .parse()
            .map_err(|_| KernelError::Unauthorized("invalid challenge nonce expiry".to_owned()))?;
        let exp_dt = Utc
            .timestamp_opt(exp_ts, 0)
            .single()
            .ok_or_else(|| KernelError::Unauthorized("nonce timestamp out of range".to_owned()))?;
        let required_tier = DefenseTier::parse(tier_str)?;

        let expected_tag =
            self.compute_nonce_tag(tenant_id, challenge_id, action, required_tier, nonce_b64u)?;
        let provided_bytes = URL_SAFE_NO_PAD
            .decode(provided_tag_b64u)
            .map_err(|_| KernelError::Unauthorized("invalid nonce hmac encoding".to_owned()))?;
        let expected_bytes = URL_SAFE_NO_PAD
            .decode(expected_tag)
            .map_err(|_| KernelError::Internal("hmac tag decode".to_owned()))?;

        if !bool::from(expected_bytes.ct_eq(&provided_bytes)) {
            return Err(KernelError::Unauthorized(
                "challenge HMAC verification failed".to_owned(),
            ));
        }
        if now >= exp_dt {
            return Err(KernelError::Unauthorized(
                "challenge nonce expired".to_owned(),
            ));
        }
        if exp_dt > now + Duration::seconds(MAX_STATELESS_NONCE_TTL_SECS) {
            return Err(KernelError::Unauthorized(
                "challenge nonce expiry exceeds 125s ceiling".to_owned(),
            ));
        }
        if proof_tier < required_tier {
            return Err(KernelError::forbidden_code(
                "BOT_ATTESTATION_REQUIRED",
                format!(
                    "challenge requires at least '{}', but proof only satisfies '{}'",
                    required_tier.as_str(),
                    proof_tier.as_str()
                ),
            ));
        }
        Ok(exp_dt)
    }

    /// Mints a short-lived (`TTL <= 120s`) single-use `BotAttestationTicket` (`sat_v1.<jti>.<exp>.<tier>.<sig>`).
    pub fn mint_attestation_ticket(
        &self,
        tenant_id: TenantId,
        action: ProtectedAction,
        tier: DefenseTier,
        now: DateTime<Utc>,
        ttl_seconds: i64,
    ) -> Result<(String, BotAttestationTicket), KernelError> {
        let clamped_ttl = ttl_seconds.clamp(15, 120);
        let expires_at = now + Duration::seconds(clamped_ttl);
        let jti = Uuid::now_v7();
        let payload = format!(
            "sat_v1|{tenant_id}|{jti}|{}|{}|{}",
            action.as_str(),
            tier.as_str(),
            expires_at.timestamp()
        );
        let sig = self.compute_raw_hmac(payload.as_bytes())?;
        let token = format!(
            "sat_v1.{jti}.{}.{}.{}",
            expires_at.timestamp(),
            tier.as_str(),
            URL_SAFE_NO_PAD.encode(sig)
        );
        Ok((
            token,
            BotAttestationTicket {
                jti,
                tenant_id,
                action,
                verified_tier: tier,
                expires_at,
            },
        ))
    }

    pub fn verify_attestation_ticket(
        &self,
        raw_token: &str,
        expected_tenant_id: TenantId,
        expected_action: ProtectedAction,
        now: DateTime<Utc>,
    ) -> Result<BotAttestationTicket, KernelError> {
        let segs: Vec<&str> = raw_token.split('.').collect();
        if segs.len() != 5 || segs[0] != "sat_v1" {
            return Err(KernelError::Unauthorized(
                "malformed X-Bot-Attestation token".to_owned(),
            ));
        }
        let jti = Uuid::parse_str(segs[1])
            .map_err(|_| KernelError::Unauthorized("invalid attestation jti".to_owned()))?;
        let exp_ts: i64 = segs[2]
            .parse()
            .map_err(|_| KernelError::Unauthorized("invalid attestation exp".to_owned()))?;
        let tier = DefenseTier::parse(segs[3])?;
        let expires_at = Utc
            .timestamp_opt(exp_ts, 0)
            .single()
            .ok_or_else(|| KernelError::Unauthorized("attestation exp out of range".to_owned()))?;

        let payload = format!(
            "sat_v1|{expected_tenant_id}|{jti}|{}|{}|{exp_ts}",
            expected_action.as_str(),
            tier.as_str()
        );
        let expected_mac = self.compute_raw_hmac(payload.as_bytes())?;
        let provided_mac = URL_SAFE_NO_PAD
            .decode(segs[4])
            .map_err(|_| KernelError::Unauthorized("invalid attestation sig b64u".to_owned()))?;

        if !bool::from(expected_mac.as_slice().ct_eq(&provided_mac)) {
            return Err(KernelError::Unauthorized(
                "X-Bot-Attestation HMAC mismatch".to_owned(),
            ));
        }
        if now >= expires_at {
            return Err(KernelError::Unauthorized(
                "X-Bot-Attestation ticket expired".to_owned(),
            ));
        }

        Ok(BotAttestationTicket {
            jti,
            tenant_id: expected_tenant_id,
            action: expected_action,
            verified_tier: tier,
            expires_at,
        })
    }

    fn compute_nonce_tag(
        &self,
        tenant_id: TenantId,
        challenge_id: Uuid,
        action: ProtectedAction,
        required_tier: DefenseTier,
        nonce_b64u: &str,
    ) -> Result<String, KernelError> {
        let msg = format!(
            "sovereign-iam-nonce-v2|{tenant_id}|{challenge_id}|{}|{}|{nonce_b64u}",
            action.as_str(),
            required_tier.as_str()
        );
        let raw = self.compute_raw_hmac(msg.as_bytes())?;
        Ok(URL_SAFE_NO_PAD.encode(raw))
    }

    fn compute_raw_hmac(&self, data: &[u8]) -> Result<[u8; 32], KernelError> {
        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .map_err(|e| KernelError::Internal(format!("hmac init: {e}")))?;
        mac.update(data);
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

#[must_use]
pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}
