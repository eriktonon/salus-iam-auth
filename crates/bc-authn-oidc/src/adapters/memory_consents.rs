use chrono::Utc;
use kernel_types::{KernelError, PrincipalId, TenantId};
use uuid::Uuid;

use crate::adapters::memory_state::AuthnMemoryState;
use crate::domain::models::PrincipalRecord;
use crate::domain::oauth_models::OidcConsentRecord;

pub(crate) fn mem_find_principal_with_hash(
    g: &AuthnMemoryState,
    tenant_id: TenantId,
    email_normalized: &str,
) -> Option<(PrincipalRecord, Option<String>)> {
    g.principals
        .values()
        .find(|(p, _)| p.tenant_id == tenant_id && p.email_normalized == email_normalized)
        .cloned()
}

pub(crate) fn mem_update_passkey_sign_count(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    credential_id: &[u8],
    new_count: u32,
) {
    if let Some(c) = g
        .passkeys
        .iter_mut()
        .find(|c| c.tenant_id == tenant_id && c.credential_id == credential_id)
    {
        c.sign_count = new_count;
    }
}

pub(crate) fn mem_try_claim_totp_step(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    step: i64,
) -> Result<bool, KernelError> {
    if step < 0 {
        return Ok(false);
    }
    if !g.principals.contains_key(&(tenant_id, principal_id)) {
        return Ok(false);
    }
    if let Some(&last_step) = g.totp_last_used_step.get(&(tenant_id, principal_id))
        && last_step >= step
    {
        return Ok(false);
    }
    g.totp_last_used_step
        .insert((tenant_id, principal_id), step);
    Ok(true)
}

pub(crate) fn mem_configure_principal_totp(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    encrypted_seed: Option<Vec<u8>>,
) -> Result<(), KernelError> {
    let (p, _) = g
        .principals
        .get_mut(&(tenant_id, principal_id))
        .ok_or_else(|| KernelError::NotFound("principal not found".to_owned()))?;
    p.mfa_totp_enabled = encrypted_seed.is_some();
    p.totp_encrypted_seed = encrypted_seed;
    g.totp_last_used_step.remove(&(tenant_id, principal_id));
    Ok(())
}

pub(crate) fn mem_get_oidc_consent(
    g: &AuthnMemoryState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    client_id: &str,
) -> Option<OidcConsentRecord> {
    g.oidc_consents
        .get(&(tenant_id, principal_id, client_id.trim().to_owned()))
        .cloned()
}

pub(crate) fn mem_upsert_oidc_consent(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    client_id: &str,
    granted_scopes: &str,
) -> Result<OidcConsentRecord, KernelError> {
    let trimmed_client = client_id.trim();
    if trimmed_client.is_empty() || trimmed_client.len() > 128 {
        return Err(KernelError::validation_field(
            "client_id",
            "must be between 1 and 128 characters",
        ));
    }
    let normalized_scopes = granted_scopes
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if normalized_scopes.is_empty() {
        return Err(KernelError::validation_field(
            "granted_scopes",
            "must not be empty",
        ));
    }
    let now = Utc::now();
    let key = (tenant_id, principal_id, trimmed_client.to_owned());
    let rec = match g.oidc_consents.get_mut(&key) {
        Some(existing) => {
            existing.granted_scopes = normalized_scopes;
            existing.updated_at = now;
            existing.clone()
        }
        None => {
            let fresh = OidcConsentRecord {
                id: Uuid::now_v7(),
                tenant_id,
                principal_id,
                client_id: trimmed_client.to_owned(),
                granted_scopes: normalized_scopes,
                created_at: now,
                updated_at: now,
            };
            g.oidc_consents.insert(key, fresh.clone());
            fresh
        }
    };
    Ok(rec)
}
