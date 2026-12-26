use chrono::Duration;
use kernel_types::KernelError;

use crate::application::hmac_nonce::{MAX_STATELESS_NONCE_TTL_SECS, sha256_hex};
use crate::application::service::BotDefenseService;
use crate::application::tier1_attestation::{
    compute_composite_key_thumbprint, verify_tier1_device_attestation, verify_tier1_privacy_pass,
};
use crate::domain::models::{
    DefenseProof, DefenseTier, NonceKind, TenantRiskPolicy, VerifiedAttestation, VerifyProofInput,
    WanOutageFallback,
};
use crate::domain::ports::ConsumeNonceRecord;

impl BotDefenseService {
    pub(crate) async fn execute_verify_proof(
        &self,
        req: VerifyProofInput,
    ) -> Result<VerifiedAttestation, KernelError> {
        let policy = self
            .policy_repo
            .get_policy_or_default(req.tenant_id)
            .await?;
        let ip_hash = sha256_hex(&req.client_ip.to_string());

        let (verified_tier, nonce_b64u, nonce_kind, nonce_exp_dt) = match &req.proof {
            DefenseProof::HmacNonceV1 {
                nonce_b64u,
                hmac_tag_b64u,
            } => {
                let exp_dt = self.hmac_auth.verify_stateless_nonce(
                    req.tenant_id,
                    req.challenge_id,
                    req.action,
                    DefenseTier::Tier0Nonce,
                    nonce_b64u,
                    hmac_tag_b64u,
                    req.now,
                )?;
                (
                    DefenseTier::Tier0Nonce,
                    nonce_b64u.as_str(),
                    NonceKind::Tier0HmacNonce,
                    exp_dt,
                )
            }
            DefenseProof::PqcDeviceAttestV1 {
                nonce_b64u,
                hmac_tag_b64u,
                timestamp_unix,
                device_ed25519_pub_b64u,
                device_mldsa65_pub_b64u,
                ed25519_sig_b64u,
                mldsa65_sig_b64u,
            } => {
                let exp_dt = self.hmac_auth.verify_stateless_nonce(
                    req.tenant_id,
                    req.challenge_id,
                    req.action,
                    DefenseTier::Tier1OfflineAttest,
                    nonce_b64u,
                    hmac_tag_b64u,
                    req.now,
                )?;
                let thumb = compute_composite_key_thumbprint(
                    device_ed25519_pub_b64u,
                    device_mldsa65_pub_b64u,
                );
                let enrolled = self
                    .device_registry
                    .find_active_by_thumbprint(req.tenant_id, &thumb)
                    .await?
                    .ok_or_else(|| {
                        KernelError::Unauthorized("unregistered Tier 1 PQC device key".to_owned())
                    })?;
                verify_tier1_device_attestation(
                    &enrolled,
                    req.tenant_id,
                    req.challenge_id,
                    req.action,
                    &req.origin,
                    nonce_b64u,
                    *timestamp_unix,
                    ed25519_sig_b64u,
                    mldsa65_sig_b64u,
                    req.now,
                )?;
                (
                    DefenseTier::Tier1OfflineAttest,
                    nonce_b64u.as_str(),
                    NonceKind::Tier1PqcDeviceAttest,
                    exp_dt,
                )
            }
            DefenseProof::PrivacyPassV1 {
                nonce_b64u,
                hmac_tag_b64u,
                issuer_key_id,
                token_ed25519_sig_b64u,
                token_mldsa65_sig_b64u,
            } => {
                let exp_dt = self.hmac_auth.verify_stateless_nonce(
                    req.tenant_id,
                    req.challenge_id,
                    req.action,
                    DefenseTier::Tier1OfflineAttest,
                    nonce_b64u,
                    hmac_tag_b64u,
                    req.now,
                )?;
                let issuer = self
                    .device_registry
                    .find_active_by_key_id(req.tenant_id, issuer_key_id)
                    .await?
                    .ok_or_else(|| {
                        KernelError::Unauthorized("unknown Privacy Pass issuer key".to_owned())
                    })?;
                verify_tier1_privacy_pass(
                    &issuer,
                    req.tenant_id,
                    req.challenge_id,
                    nonce_b64u,
                    token_ed25519_sig_b64u,
                    token_mldsa65_sig_b64u,
                    req.now,
                )?;
                (
                    DefenseTier::Tier1OfflineAttest,
                    nonce_b64u.as_str(),
                    NonceKind::Tier1PrivacyPass,
                    exp_dt,
                )
            }
            DefenseProof::ExternalTier2V1 {
                nonce_b64u,
                hmac_tag_b64u,
                external_verifier_token,
            } => {
                let exp_dt = self.hmac_auth.verify_stateless_nonce(
                    req.tenant_id,
                    req.challenge_id,
                    req.action,
                    DefenseTier::Tier2ExternalOpt,
                    nonce_b64u,
                    hmac_tag_b64u,
                    req.now,
                )?;
                self.verify_tier2_with_circuit_breaker(&req, &policy, external_verifier_token)
                    .await?;
                (
                    DefenseTier::Tier2ExternalOpt,
                    nonce_b64u.as_str(),
                    NonceKind::Tier2ExternalTicket,
                    exp_dt,
                )
            }
        };

        if nonce_exp_dt > req.now + Duration::seconds(MAX_STATELESS_NONCE_TTL_SECS) {
            return Err(KernelError::Unauthorized(
                "challenge nonce expiry exceeds 125s ceiling".to_owned(),
            ));
        }

        let nonce_hash = sha256_hex(&format!("{}|{}", req.challenge_id, nonce_b64u));
        let ttl_secs = policy.clamped_attestation_ttl_secs();
        let replay_expires_at = nonce_exp_dt.max(req.now + Duration::seconds(ttl_secs));
        let consumed = self
            .replay_store
            .try_consume_once(ConsumeNonceRecord {
                tenant_id: req.tenant_id,
                nonce_jti_sha256: &nonce_hash,
                kind: nonce_kind,
                action: req.action,
                client_ip_hash: Some(&ip_hash),
                tls_pqc_negotiated: req.tls_pqc_negotiated,
                now: req.now,
                expires_at: replay_expires_at,
            })
            .await?;
        if !consumed {
            return Err(KernelError::conflict_code(
                "NONCE_REPLAY_DETECTED",
                "challenge proof already consumed",
                None,
            ));
        }

        let (token_str, ticket) = self.hmac_auth.mint_attestation_ticket(
            req.tenant_id,
            req.action,
            verified_tier,
            req.now,
            ttl_secs,
        )?;
        Ok(VerifiedAttestation {
            attestation_token: token_str,
            verified_tier: verified_tier.as_str().to_owned(),
            single_use: true,
            expires_at: ticket.expires_at,
        })
    }

    async fn verify_tier2_with_circuit_breaker(
        &self,
        req: &VerifyProofInput,
        policy: &TenantRiskPolicy,
        external_token: &str,
    ) -> Result<(), KernelError> {
        if !self.circuit_breaker.allow_call(req.now) {
            return match policy.wan_outage_fallback {
                WanOutageFallback::FallbackToTier1 => Err(KernelError::forbidden_code(
                    "BOT_ATTESTATION_REQUIRED",
                    "Tier 2 WAN circuit open; retry with Tier 1 offline cryptographic attestation",
                )),
                WanOutageFallback::FailClosed => Err(KernelError::ServiceUnavailable(
                    "Tier 2 external challenge verifier circuit open".to_owned(),
                )),
            };
        }

        let verifier = self.tier2_verifier.as_ref().ok_or_else(|| {
            KernelError::ServiceUnavailable("Tier 2 external verifier not configured".to_owned())
        })?;
        let vault_ref = policy.external_secret_vault_ref.as_ref().ok_or_else(|| {
            KernelError::Internal("missing external_secret_vault_ref in risk policy".to_owned())
        })?;

        match verifier
            .verify_external_token(
                req.tenant_id,
                policy.external_verifier_kind,
                vault_ref,
                external_token,
                &req.client_ip.to_string(),
                policy.clamped_external_timeout_ms(),
            )
            .await
        {
            Ok(true) => {
                self.circuit_breaker.record_success();
                Ok(())
            }
            Ok(false) => {
                self.circuit_breaker.record_success();
                Err(KernelError::Unauthorized(
                    "external challenge token rejected by upstream verifier".to_owned(),
                ))
            }
            Err(_) => {
                self.circuit_breaker
                    .record_failure(req.now, policy.circuit_breaker_failure_threshold);
                match policy.wan_outage_fallback {
                    WanOutageFallback::FallbackToTier1 => Err(KernelError::forbidden_code(
                        "BOT_ATTESTATION_REQUIRED",
                        "Tier 2 WAN unreachable; fallback to Tier 1 offline PQC attestation active",
                    )),
                    WanOutageFallback::FailClosed => Err(KernelError::ServiceUnavailable(
                        "Tier 2 WAN verifier unreachable under FailClosed policy".to_owned(),
                    )),
                }
            }
        }
    }
}
