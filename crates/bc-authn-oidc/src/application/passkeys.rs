use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, TenantId};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::application::passkey_ceremony::CeremonyStore;
pub use crate::application::passkey_ceremony::{
    COSE_ALG_EDDSA, COSE_ALG_ES256, COSE_ALG_MLDSA65, MAX_ACTIVE_PASSKEY_CEREMONIES,
    PasskeyAuthFinishInput, PasskeyChallengeIssued, PasskeyCredParam, PasskeyRegisterFinishInput,
    PasskeyUserEntity, default_pqc_pub_key_cred_params,
};
use crate::application::passkey_crypto::{
    decode_cose_passkey_pubkey, mint_phantom_cookie_session, verify_client_and_auth_data,
    verify_passkey_signature,
};
use crate::domain::models::{
    IssuedPhantomCookie, NewPasskeyCredential, PasskeyCredentialRecord, PrincipalStatus,
};
use crate::domain::ports::AuthnRepository;

/// FIDO2 / WebAuthn Level 3 Passkey service supporting COSE `-49` (`ML-DSA-65`) and `-8` (`EdDSA`)
/// with bounded `16_384` ceremony cache and principal active/lockout enforcement (`AD-06`, `F-16`).
pub struct PasskeyService {
    repo: Arc<dyn AuthnRepository>,
    ceremonies: CeremonyStore,
}

impl PasskeyService {
    #[must_use]
    pub fn new(repo: Arc<dyn AuthnRepository>) -> Self {
        Self::with_max_ceremonies(repo, MAX_ACTIVE_PASSKEY_CEREMONIES)
    }

    #[must_use]
    pub fn with_max_ceremonies(repo: Arc<dyn AuthnRepository>, max_ceremonies: usize) -> Self {
        Self {
            repo,
            ceremonies: CeremonyStore::new(max_ceremonies),
        }
    }

    pub fn begin_registration(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        rp_id: &str,
        origin: &str,
        now: DateTime<Utc>,
    ) -> Result<PasskeyChallengeIssued, KernelError> {
        self.ceremonies
            .issue(tid, Some((pid, None)), rp_id, origin, now)
    }

    pub fn begin_registration_with_user(
        &self,
        tid: TenantId,
        pid: PrincipalId,
        user_labels: (String, String),
        rp_id: &str,
        origin: &str,
        now: DateTime<Utc>,
    ) -> Result<PasskeyChallengeIssued, KernelError> {
        self.ceremonies
            .issue(tid, Some((pid, Some(user_labels))), rp_id, origin, now)
    }

    pub fn begin_authentication(
        &self,
        tenant_id: TenantId,
        rp_id: &str,
        expected_origin: &str,
        now: DateTime<Utc>,
    ) -> Result<PasskeyChallengeIssued, KernelError> {
        self.ceremonies
            .issue(tenant_id, None, rp_id, expected_origin, now)
    }

    pub async fn finish_registration(
        &self,
        input: PasskeyRegisterFinishInput,
    ) -> Result<PasskeyCredentialRecord, KernelError> {
        let ceremony =
            self.ceremonies
                .consume(input.ceremony_id, input.tenant_id, true, input.now)?;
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
        let _ = decode_cose_passkey_pubkey(&cose_raw)?;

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
            self.ceremonies
                .consume(input.ceremony_id, input.tenant_id, false, input.now)?;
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

        let principal = self
            .repo
            .find_principal_by_id(input.tenant_id, cred.principal_id)
            .await?
            .ok_or_else(|| KernelError::Unauthorized("Passkey principal not found".to_owned()))?;
        if principal.status != PrincipalStatus::Active
            || principal
                .locked_until
                .is_some_and(|until| until > input.now)
        {
            return Err(KernelError::Locked(
                "principal account is locked or offboarded".to_owned(),
            ));
        }

        if (cred.sign_count > 0 || new_sign_count > 0) && new_sign_count <= cred.sign_count {
            return Err(KernelError::Unauthorized(
                "Passkey cloning suspected: non-monotonic authenticator sign_count".to_owned(),
            ));
        }

        let decoded_pk = decode_cose_passkey_pubkey(&cred.public_key_cose)?;
        let sig_vec = URL_SAFE_NO_PAD
            .decode(&input.signature_b64u)
            .map_err(|_| KernelError::Unauthorized("invalid Passkey signature b64u".to_owned()))?;

        let mut signed_payload = Vec::with_capacity(auth_data_raw.len() + 32);
        signed_payload.extend_from_slice(&auth_data_raw);
        signed_payload.extend_from_slice(&Sha256::digest(&client_data_raw));
        let amr = verify_passkey_signature(&decoded_pk, &signed_payload, &sig_vec)?;

        self.repo
            .update_webauthn_sign_count(input.tenant_id, &cred.credential_id, new_sign_count)
            .await?;

        mint_phantom_cookie_session(
            self.repo.as_ref(),
            input.tenant_id,
            cred.principal_id,
            amr,
            input.session_ttl_seconds,
            input.client_ip,
            input.now,
        )
        .await
    }
}
