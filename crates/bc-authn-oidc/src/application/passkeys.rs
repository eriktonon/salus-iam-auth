use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use kernel_pqc::fill_os_random;
use kernel_types::{KernelError, PrincipalId, TenantId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::application::passkey_crypto::{
    decode_cose_okp_ed25519_pubkey, mint_phantom_cookie_session, verify_client_and_auth_data,
};
use crate::domain::models::{IssuedPhantomCookie, NewPasskeyCredential, PasskeyCredentialRecord};
use crate::domain::ports::AuthnRepository;

#[derive(Debug, Clone)]
struct StoredCeremony {
    tenant_id: TenantId,
    principal_id: Option<PrincipalId>,
    challenge_b64u: String,
    rp_id: String,
    expected_origin: String,
    is_registration: bool,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyChallengeIssued {
    pub ceremony_id: Uuid,
    pub challenge_b64u: String,
    pub rp_id: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct PasskeyRegisterFinishInput {
    pub ceremony_id: Uuid,
    pub tenant_id: TenantId,
    pub principal_id: PrincipalId,
    pub credential_id_b64u: String,
    pub public_key_cose_b64u: String,
    pub client_data_json_b64u: String,
    pub authenticator_data_b64u: String,
    pub label: String,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct PasskeyAuthFinishInput {
    pub ceremony_id: Uuid,
    pub tenant_id: TenantId,
    pub credential_id_b64u: String,
    pub client_data_json_b64u: String,
    pub authenticator_data_b64u: String,
    pub signature_b64u: String,
    pub session_ttl_seconds: i64,
    pub client_ip: Option<String>,
    pub now: DateTime<Utc>,
}

/// FIDO2 / WebAuthn Passkey service enforcing `rp_id`, `origin`, `UV`, signature, and `sign_count` anti-cloning (`AD-06`).
pub struct PasskeyService {
    repo: Arc<dyn AuthnRepository>,
    ceremonies: RwLock<HashMap<Uuid, StoredCeremony>>,
}

impl PasskeyService {
    #[must_use]
    pub fn new(repo: Arc<dyn AuthnRepository>) -> Self {
        Self {
            repo,
            ceremonies: RwLock::new(HashMap::new()),
        }
    }

    pub fn begin_registration(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        rp_id: &str,
        expected_origin: &str,
        now: DateTime<Utc>,
    ) -> Result<PasskeyChallengeIssued, KernelError> {
        self.issue_ceremony(
            tenant_id,
            Some(principal_id),
            rp_id,
            expected_origin,
            true,
            now,
        )
    }

    pub fn begin_authentication(
        &self,
        tenant_id: TenantId,
        rp_id: &str,
        expected_origin: &str,
        now: DateTime<Utc>,
    ) -> Result<PasskeyChallengeIssued, KernelError> {
        self.issue_ceremony(tenant_id, None, rp_id, expected_origin, false, now)
    }

    fn issue_ceremony(
        &self,
        tenant_id: TenantId,
        principal_id: Option<PrincipalId>,
        rp_id: &str,
        expected_origin: &str,
        is_registration: bool,
        now: DateTime<Utc>,
    ) -> Result<PasskeyChallengeIssued, KernelError> {
        let mut chal_bytes = [0u8; 32];
        fill_os_random(&mut chal_bytes);
        let challenge_b64u = URL_SAFE_NO_PAD.encode(chal_bytes);
        let ceremony_id = Uuid::now_v7();
        let expires_at = now + Duration::seconds(120);

        let mut guard = self
            .ceremonies
            .write()
            .map_err(|_| KernelError::Internal("passkey ceremony lock poisoned".to_owned()))?;
        guard.retain(|_, c| c.expires_at > now);
        guard.insert(
            ceremony_id,
            StoredCeremony {
                tenant_id,
                principal_id,
                challenge_b64u: challenge_b64u.clone(),
                rp_id: rp_id.to_owned(),
                expected_origin: expected_origin.to_owned(),
                is_registration,
                expires_at,
            },
        );
        Ok(PasskeyChallengeIssued {
            ceremony_id,
            challenge_b64u,
            rp_id: rp_id.to_owned(),
            expires_at,
        })
    }

    pub async fn finish_registration(
        &self,
        input: PasskeyRegisterFinishInput,
    ) -> Result<PasskeyCredentialRecord, KernelError> {
        let ceremony =
            self.consume_ceremony(input.ceremony_id, input.tenant_id, true, input.now)?;
        if ceremony.principal_id != Some(input.principal_id) {
            return Err(KernelError::Unauthorized(
                "ceremony principal mismatch".to_owned(),
            ));
        }

        let (_, _, sign_count) = verify_client_and_auth_data(
            &ceremony.challenge_b64u,
            &ceremony.rp_id,
            &ceremony.expected_origin,
            "webauthn.create",
            &input.client_data_json_b64u,
            &input.authenticator_data_b64u,
        )?;

        let cred_raw = URL_SAFE_NO_PAD
            .decode(&input.credential_id_b64u)
            .map_err(|_| KernelError::validation("invalid credential_id_b64u"))?;
        if !(16..=1024).contains(&cred_raw.len()) {
            return Err(KernelError::validation("credential_id must be 16..=1024 B"));
        }
        let cose_raw = URL_SAFE_NO_PAD
            .decode(&input.public_key_cose_b64u)
            .map_err(|_| KernelError::validation("invalid public_key_cose_b64u"))?;
        let _ = decode_cose_okp_ed25519_pubkey(&cose_raw)?;

        self.repo
            .save_webauthn_credential(NewPasskeyCredential {
                id: Uuid::now_v7(),
                tenant_id: input.tenant_id,
                principal_id: input.principal_id,
                credential_id: cred_raw,
                credential_id_b64u: input.credential_id_b64u,
                public_key_cose: cose_raw,
                sign_count,
                rp_id: ceremony.rp_id,
                user_verified: true,
                label: if input.label.trim().is_empty() {
                    "Primary Passkey".to_owned()
                } else {
                    input.label
                },
            })
            .await
    }

    pub async fn finish_authentication(
        &self,
        input: PasskeyAuthFinishInput,
    ) -> Result<IssuedPhantomCookie, KernelError> {
        let ceremony =
            self.consume_ceremony(input.ceremony_id, input.tenant_id, false, input.now)?;
        let (client_data_raw, auth_data_raw, new_sign_count) = verify_client_and_auth_data(
            &ceremony.challenge_b64u,
            &ceremony.rp_id,
            &ceremony.expected_origin,
            "webauthn.get",
            &input.client_data_json_b64u,
            &input.authenticator_data_b64u,
        )?;

        let cred = self
            .repo
            .find_webauthn_credential_by_b64u(input.tenant_id, &input.credential_id_b64u)
            .await?
            .ok_or_else(|| KernelError::Unauthorized("unknown Passkey credential".to_owned()))?;
        if cred.rp_id != ceremony.rp_id {
            return Err(KernelError::Unauthorized(
                "Passkey rp_id mismatch".to_owned(),
            ));
        }

        if (cred.sign_count > 0 || new_sign_count > 0) && new_sign_count <= cred.sign_count {
            return Err(KernelError::Unauthorized(
                "Passkey cloning suspected: non-monotonic authenticator sign_count".to_owned(),
            ));
        }

        let pk_bytes = decode_cose_okp_ed25519_pubkey(&cred.public_key_cose)?;
        let vk = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| KernelError::Unauthorized("invalid stored Passkey key".to_owned()))?;
        let sig_vec = URL_SAFE_NO_PAD
            .decode(&input.signature_b64u)
            .map_err(|_| KernelError::Unauthorized("invalid Passkey signature b64u".to_owned()))?;
        let sig_arr: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| KernelError::Unauthorized("Passkey signature must be 64 B".to_owned()))?;

        let client_hash = Sha256::digest(&client_data_raw);
        let mut signed_payload = Vec::with_capacity(auth_data_raw.len() + 32);
        signed_payload.extend_from_slice(&auth_data_raw);
        signed_payload.extend_from_slice(&client_hash);

        vk.verify_strict(&signed_payload, &EdSignature::from_bytes(&sig_arr))
            .map_err(|_| {
                KernelError::Unauthorized("Passkey cryptographic verification failed".to_owned())
            })?;

        self.repo
            .update_webauthn_sign_count(input.tenant_id, &cred.credential_id, new_sign_count)
            .await?;

        mint_phantom_cookie_session(
            self.repo.as_ref(),
            input.tenant_id,
            cred.principal_id,
            vec!["passkey".to_owned(), "hwk".to_owned()],
            input.session_ttl_seconds,
            input.client_ip,
            input.now,
        )
        .await
    }

    fn consume_ceremony(
        &self,
        ceremony_id: Uuid,
        tenant_id: TenantId,
        expect_registration: bool,
        now: DateTime<Utc>,
    ) -> Result<StoredCeremony, KernelError> {
        let mut guard = self
            .ceremonies
            .write()
            .map_err(|_| KernelError::Internal("passkey ceremony lock poisoned".to_owned()))?;
        let c = guard.remove(&ceremony_id).ok_or_else(|| {
            KernelError::Unauthorized("unknown or consumed Passkey ceremony".to_owned())
        })?;
        if c.tenant_id != tenant_id
            || c.is_registration != expect_registration
            || now >= c.expires_at
        {
            return Err(KernelError::Unauthorized(
                "invalid or expired Passkey ceremony".to_owned(),
            ));
        }
        Ok(c)
    }
}
