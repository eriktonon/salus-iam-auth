use std::collections::HashMap;
use std::sync::RwLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use kernel_pqc::fill_os_random;
use kernel_types::{KernelError, PrincipalId, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Hard ceiling on concurrent in-memory WebAuthn / Passkey ceremonies (`F-16`).
pub const MAX_ACTIVE_PASSKEY_CEREMONIES: usize = 16_384;
pub const COSE_ALG_MLDSA65: i32 = -49;
pub const COSE_ALG_EDDSA: i32 = -8;
pub const COSE_ALG_ES256: i32 = -7;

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

#[derive(Debug, Clone)]
pub(crate) struct StoredCeremony {
    pub tenant_id: TenantId,
    pub principal_id: Option<PrincipalId>,
    pub challenge_b64u: String,
    pub rp_id: String,
    pub expected_origin: String,
    pub is_registration: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredParam {
    #[serde(rename = "type")]
    pub cred_type: String,
    pub alg: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyUserEntity {
    pub id: String,
    pub name: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyChallengeIssued {
    pub ceremony_id: Uuid,
    pub challenge_b64u: String,
    pub rp_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<PasskeyUserEntity>,
    #[serde(rename = "pubKeyCredParams", default)]
    pub pub_key_cred_params: Vec<PasskeyCredParam>,
    #[serde(default)]
    pub options: serde_json::Value,
    pub expires_at: DateTime<Utc>,
}

#[must_use]
pub fn default_pqc_pub_key_cred_params() -> Vec<PasskeyCredParam> {
    [COSE_ALG_MLDSA65, COSE_ALG_EDDSA, COSE_ALG_ES256]
        .into_iter()
        .map(|alg| PasskeyCredParam {
            cred_type: "public-key".to_owned(),
            alg,
        })
        .collect()
}

pub(crate) struct CeremonyStore {
    ceremonies: RwLock<HashMap<Uuid, StoredCeremony>>,
    max_capacity: usize,
}

impl CeremonyStore {
    pub fn new(max_capacity: usize) -> Self {
        Self {
            ceremonies: RwLock::new(HashMap::new()),
            max_capacity: max_capacity.max(1),
        }
    }

    pub fn issue(
        &self,
        tenant_id: TenantId,
        reg_subject: Option<(PrincipalId, Option<(String, String)>)>,
        rp_id: &str,
        expected_origin: &str,
        now: DateTime<Utc>,
    ) -> Result<PasskeyChallengeIssued, KernelError> {
        let is_registration = reg_subject.is_some();
        let principal_id = reg_subject.as_ref().map(|(pid, _)| *pid);
        let user_override = reg_subject.and_then(|(_, u)| u);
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
        if guard.len() >= self.max_capacity {
            return Err(KernelError::RateLimited(
                "Passkey active ceremony capacity exhausted".to_owned(),
            ));
        }

        let (user, pub_key_cred_params, options) = if is_registration {
            let pid = principal_id.unwrap_or_default();
            let (name, display_name) =
                user_override.unwrap_or_else(|| (pid.to_string(), pid.to_string()));
            let user_ent = PasskeyUserEntity {
                id: URL_SAFE_NO_PAD.encode(pid.as_uuid().as_bytes()),
                name,
                display_name,
            };
            let params = default_pqc_pub_key_cred_params();
            let opts = serde_json::json!({
                "challenge": challenge_b64u, "rp": { "id": rp_id, "name": rp_id },
                "user": user_ent, "pubKeyCredParams": params, "timeout": 120_000,
                "authenticatorSelection": { "userVerification": "required" },
            });
            (Some(user_ent), params, opts)
        } else {
            let opts = serde_json::json!({
                "challenge": challenge_b64u, "rpId": rp_id, "timeout": 120_000, "userVerification": "required",
            });
            (None, Vec::new(), opts)
        };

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
            user,
            pub_key_cred_params,
            options,
            expires_at,
        })
    }

    pub fn consume(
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
