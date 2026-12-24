use chrono::{DateTime, Duration, Utc};
use kernel_types::{KernelError, PrincipalId, TenantId};
use uuid::Uuid;

use crate::adapters::memory_state::{AuthnMemoryState, StoredRefresh};
use crate::domain::models::PrincipalStatus;
use crate::domain::oauth_models::{
    AuthorizationCodeRecord, ParRequestRecord, RefreshRotationOutcome, RefreshTokenRecord,
    RotateRefreshInput,
};

pub(crate) fn mem_consume_par(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    request_uri: &str,
    now: DateTime<Utc>,
) -> Option<ParRequestRecord> {
    let (par, consumed) = g.pars.get_mut(&(tenant_id, request_uri.to_owned()))?;
    if *consumed || par.expires_at <= now {
        return None;
    }
    *consumed = true;
    Some(par.clone())
}

pub(crate) fn mem_consume_auth_code(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    code_sha256: &str,
    now: DateTime<Utc>,
) -> Option<AuthorizationCodeRecord> {
    let (rec, consumed) = g.auth_codes.get_mut(code_sha256)?;
    if rec.tenant_id != tenant_id || *consumed || rec.expires_at <= now {
        return None;
    }
    *consumed = true;
    Some(rec.clone())
}

pub(crate) fn mem_rotate_refresh(
    g: &mut AuthnMemoryState,
    input: RotateRefreshInput,
) -> Result<RefreshRotationOutcome, KernelError> {
    let Some(existing) = g.refresh_tokens.get(&input.presented_token_sha256).cloned() else {
        return Ok(RefreshRotationOutcome::NotFoundOrExpired);
    };
    if existing.record.tenant_id != input.tenant_id || existing.record.client_id != input.client_id
    {
        return Ok(RefreshRotationOutcome::NotFoundOrExpired);
    }

    if existing.consumed_at.is_some() {
        let fam = existing.record.family_id;
        let mut killed = 0_u64;
        for rt in g.refresh_tokens.values_mut() {
            if rt.record.tenant_id == input.tenant_id
                && rt.record.family_id == fam
                && rt.revoked_at.is_none()
            {
                rt.revoked_at = Some(input.now);
                killed += 1;
            }
        }
        if let Some(sid) = existing.record.session_id
            && let Some(sess) = g.sessions.get_mut(&sid)
        {
            sess.revoked_at = Some(input.now);
        }
        return Ok(RefreshRotationOutcome::ReuseDetectedFamilyKilled {
            family_id: fam,
            principal_id: existing.record.principal_id,
            revoked_count: killed,
        });
    }

    if existing.revoked_at.is_some() || existing.record.expires_at <= input.now {
        return Ok(RefreshRotationOutcome::NotFoundOrExpired);
    }

    if let Some(cur) = g.refresh_tokens.get_mut(&input.presented_token_sha256) {
        cur.consumed_at = Some(input.now);
    }
    let next_rec = RefreshTokenRecord {
        id: input.new_token_id,
        tenant_id: existing.record.tenant_id,
        principal_id: existing.record.principal_id,
        session_id: existing.record.session_id,
        family_id: existing.record.family_id,
        parent_token_id: Some(existing.record.id),
        client_id: existing.record.client_id,
        token_sha256: input.new_token_sha256.clone(),
        scope: existing.record.scope,
        amr: existing.record.amr,
        rotation_generation: existing.record.rotation_generation + 1,
        expires_at: input.now + Duration::seconds(input.ttl_seconds),
    };
    g.refresh_tokens.insert(
        input.new_token_sha256,
        StoredRefresh {
            record: next_rec.clone(),
            consumed_at: None,
            revoked_at: None,
        },
    );
    Ok(RefreshRotationOutcome::Rotated(next_rec))
}

pub(crate) fn mem_revoke_all_principal(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    now: DateTime<Utc>,
) -> u64 {
    let mut count = 0_u64;
    if let Some((p, _)) = g.principals.get_mut(&(tenant_id, principal_id)) {
        p.status = PrincipalStatus::Offboarded;
    }
    for s in g.sessions.values_mut() {
        if s.record.tenant_id == tenant_id
            && s.record.principal_id == principal_id
            && s.revoked_at.is_none()
        {
            s.revoked_at = Some(now);
            count += 1;
        }
    }
    for rt in g.refresh_tokens.values_mut() {
        if rt.record.tenant_id == tenant_id
            && rt.record.principal_id == principal_id
            && rt.revoked_at.is_none()
        {
            rt.revoked_at = Some(now);
            count += 1;
        }
    }
    let _ = Uuid::nil();
    count
}

pub(crate) fn mem_revoke_refresh_by_hash(
    g: &mut AuthnMemoryState,
    tenant_id: TenantId,
    token_sha256: &str,
    now: DateTime<Utc>,
) -> bool {
    if let Some(rt) = g.refresh_tokens.get_mut(token_sha256)
        && rt.record.tenant_id == tenant_id
        && rt.revoked_at.is_none()
    {
        rt.revoked_at = Some(now);
        return true;
    }
    false
}
