use chrono::{DateTime, Duration, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};

use crate::adapters::memory_state::{AuthnMemoryState, StoredSession};
use crate::domain::models::{
    AuthenticatedPrincipalView, NewPasskeyCredential, NewPhantomSession, NewPrincipalInput,
    PasskeyCredentialRecord, PhantomSessionRecord, PrincipalRecord, PrincipalStatus,
};

pub(crate) fn mem_create_principal(
    g: &mut AuthnMemoryState,
    input: NewPrincipalInput,
) -> Result<PrincipalRecord, KernelError> {
    if g.principals.values().any(|(p, _)| {
        p.tenant_id == input.tenant_id && p.email_normalized == input.email_normalized
    }) {
        return Err(KernelError::Conflict(
            "principal email already registered".to_owned(),
        ));
    }
    let rec = PrincipalRecord {
        id: input.id,
        tenant_id: input.tenant_id,
        principal_kind: input.principal_kind.as_str().to_owned(),
        email: input.email,
        email_normalized: input.email_normalized,
        email_verified: input.email_verified,
        display_name: input.display_name,
        mfa_totp_enabled: false,
        totp_encrypted_seed: None,
        status: PrincipalStatus::Active,
        failed_login_count: 0,
        locked_until: None,
        created_at: Utc::now(),
    };
    g.principals.insert(
        (rec.tenant_id, rec.id),
        (rec.clone(), input.password_argon2id_hash),
    );
    Ok(rec)
}

pub(crate) fn mem_record_failed_login(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    max_attempts: i16,
    lockout_seconds: i64,
    now: DateTime<Utc>,
) {
    if let Some((p, _)) = g.principals.get_mut(&(tenant_id, principal_id)) {
        p.failed_login_count = p.failed_login_count.saturating_add(1);
        if p.failed_login_count >= max_attempts {
            p.locked_until = Some(now + Duration::seconds(lockout_seconds));
            p.status = PrincipalStatus::Locked;
        }
    }
}

pub(crate) fn mem_create_session(
    g: &mut AuthnMemoryState,
    input: NewPhantomSession,
) -> PhantomSessionRecord {
    let rec = PhantomSessionRecord {
        id: input.id,
        tenant_id: input.tenant_id,
        principal_id: input.principal_id,
        amr: input.amr,
        scopes: input.scopes,
        transport_pqc_suite: input.transport_pqc_suite,
        issued_at: input.issued_at,
        expires_at: input.expires_at,
    };
    g.sessions.insert(
        rec.id,
        StoredSession {
            record: rec.clone(),
            token_sha256: input.token_sha256,
            revoked_at: None,
        },
    );
    rec
}

pub(crate) fn mem_find_session(
    g: &AuthnMemoryState,
    token_sha256: &str,
    now: DateTime<Utc>,
) -> Option<AuthenticatedPrincipalView> {
    let sess = g.sessions.values().find(|s| {
        s.token_sha256 == token_sha256 && s.revoked_at.is_none() && s.record.expires_at > now
    })?;
    let (p, _) = g
        .principals
        .get(&(sess.record.tenant_id, sess.record.principal_id))?;
    Some(AuthenticatedPrincipalView {
        session_id: sess.record.id,
        tenant_id: sess.record.tenant_id,
        principal_id: sess.record.principal_id,
        email: p.email.clone(),
        display_name: p.display_name.clone(),
        principal_status: p.status,
        amr: sess.record.amr.clone(),
        scopes: sess.record.scopes.clone(),
        transport_pqc_suite: sess.record.transport_pqc_suite.clone(),
        expires_at: sess.record.expires_at,
    })
}

pub(crate) fn mem_revoke_session(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    session_id: SessionId,
) {
    if let Some(s) = g.sessions.get_mut(&session_id)
        && s.record.tenant_id == tenant_id
    {
        s.revoked_at = Some(Utc::now());
    }
}

pub(crate) fn mem_save_passkey(
    g: &mut AuthnMemoryState,
    cred: NewPasskeyCredential,
) -> Result<PasskeyCredentialRecord, KernelError> {
    if g.passkeys
        .iter()
        .any(|c| c.tenant_id == cred.tenant_id && c.credential_id_b64u == cred.credential_id_b64u)
    {
        return Err(KernelError::Conflict(
            "Passkey credential_id already registered".to_owned(),
        ));
    }
    let rec = PasskeyCredentialRecord {
        id: cred.id,
        tenant_id: cred.tenant_id,
        principal_id: cred.principal_id,
        credential_id: cred.credential_id,
        credential_id_b64u: cred.credential_id_b64u,
        public_key_cose: cred.public_key_cose,
        sign_count: cred.sign_count,
        rp_id: cred.rp_id,
        user_verified: cred.user_verified,
        label: cred.label,
        status: "active".to_owned(),
        created_at: Utc::now(),
    };
    g.passkeys.push(rec.clone());
    Ok(rec)
}

pub(crate) fn mem_reset_failed_login(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
) {
    if let Some((p, _)) = g.principals.get_mut(&(tenant_id, principal_id)) {
        p.failed_login_count = 0;
        p.locked_until = None;
        if p.status == PrincipalStatus::Locked {
            p.status = PrincipalStatus::Active;
        }
    }
}

pub(crate) fn mem_list_passkeys(
    g: &AuthnMemoryState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
) -> Vec<PasskeyCredentialRecord> {
    g.passkeys
        .iter()
        .filter(|c| {
            c.tenant_id == tenant_id && c.principal_id == principal_id && c.status == "active"
        })
        .cloned()
        .collect()
}

pub(crate) fn mem_find_passkey(
    g: &AuthnMemoryState,
    tenant_id: TenantId,
    credential_id_b64u: &str,
) -> Option<PasskeyCredentialRecord> {
    g.passkeys
        .iter()
        .find(|c| {
            c.tenant_id == tenant_id
                && c.credential_id_b64u == credential_id_b64u
                && c.status == "active"
        })
        .cloned()
}

pub(crate) fn mem_list_principals(
    g: &AuthnMemoryState,
    tenant_id: TenantId,
    page: u32,
    limit: u32,
) -> (Vec<PrincipalRecord>, u64) {
    let mut all: Vec<PrincipalRecord> = g
        .principals
        .values()
        .filter(|(p, _)| p.tenant_id == tenant_id)
        .map(|(p, _)| p.clone())
        .collect();
    all.sort_by_key(|a| (a.created_at, a.id.as_uuid()));
    let total = u64::try_from(all.len()).unwrap_or(0);
    let safe_page = usize::try_from(page.max(1)).unwrap_or(1);
    let safe_limit = usize::try_from(limit.clamp(1, 100)).unwrap_or(20);
    let offset = safe_page.saturating_sub(1).saturating_mul(safe_limit);
    let items = all.into_iter().skip(offset).take(safe_limit).collect();
    (items, total)
}

pub(crate) fn mem_update_principal_admin(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    display_name: Option<String>,
    status: Option<PrincipalStatus>,
    password_argon2id_hash: Option<String>,
) -> Result<PrincipalRecord, KernelError> {
    let trimmed_display = match display_name {
        Some(raw) => {
            let t = raw.trim().to_owned();
            if !(2..=120).contains(&t.len()) || t.chars().count() < 2 {
                return Err(KernelError::validation_field(
                    "display_name",
                    "must be between 2 and 120 characters",
                ));
            }
            Some(t)
        }
        None => None,
    };
    let should_revoke =
        password_argon2id_hash.is_some() || status.is_some_and(|s| s != PrincipalStatus::Active);
    let updated = {
        let (p, hash_slot) = g
            .principals
            .get_mut(&(tenant_id, principal_id))
            .ok_or_else(|| KernelError::NotFound("principal not found".to_owned()))?;
        if let Some(dn) = trimmed_display {
            p.display_name = dn;
        }
        if let Some(st) = status {
            p.status = st;
            if st == PrincipalStatus::Active {
                p.failed_login_count = 0;
                p.locked_until = None;
            }
        }
        if let Some(new_hash) = password_argon2id_hash {
            *hash_slot = Some(new_hash);
        }
        p.clone()
    };
    if should_revoke {
        let now = Utc::now();
        for s in g.sessions.values_mut() {
            if s.record.tenant_id == tenant_id
                && s.record.principal_id == principal_id
                && s.revoked_at.is_none()
            {
                s.revoked_at = Some(now);
            }
        }
        for rt in g.refresh_tokens.values_mut() {
            if rt.record.tenant_id == tenant_id
                && rt.record.principal_id == principal_id
                && rt.revoked_at.is_none()
            {
                rt.revoked_at = Some(now);
            }
        }
    }
    Ok(updated)
}
