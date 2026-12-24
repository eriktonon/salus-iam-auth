use std::collections::BTreeSet;

use bc_authz_zanzibar::{RelationTuple, TupleMutation};
use kernel_types::{KernelError, PrincipalId, TenantId};

use crate::state::IamAppState;

pub const ADMIN_DEFAULT_PERMISSIONS: &[&str] = &[
    "iam:admin",
    "wally:pipelines:read",
    "wally:pipelines:write",
    "wally:runs:trigger",
    "wally:runs:approve",
    "wally:vault:manage",
];

pub const OPERATOR_DEFAULT_PERMISSIONS: &[&str] = &[
    "wally:pipelines:read",
    "wally:runs:trigger",
    "wally:runs:approve",
];

pub const VIEWER_DEFAULT_PERMISSIONS: &[&str] = &["wally:pipelines:read"];

pub fn normalize_role(raw: &str) -> Result<&'static str, KernelError> {
    match raw.trim() {
        "admin" => Ok("admin"),
        "operator" => Ok("operator"),
        "viewer" => Ok("viewer"),
        _ => Err(KernelError::validation_field(
            "role",
            "must be one of: admin, operator, viewer",
        )),
    }
}

#[must_use]
pub fn default_permissions_for_role(role: &str) -> Vec<String> {
    let slice = match role {
        "admin" => ADMIN_DEFAULT_PERMISSIONS,
        "operator" => OPERATOR_DEFAULT_PERMISSIONS,
        _ => VIEWER_DEFAULT_PERMISSIONS,
    };
    slice.iter().map(|s| (*s).to_owned()).collect()
}

/// Merges session/token `base_scopes` with Zanzibar tuples into a sorted, deduplicated `direct_roles` vector.
#[must_use]
pub fn merge_direct_roles(
    tenant_slug: &str,
    base_scopes: &[String],
    tuples: &[RelationTuple],
) -> Vec<String> {
    let mut roles = BTreeSet::new();
    for scope in base_scopes {
        let trimmed = scope.trim();
        if !trimmed.is_empty() {
            roles.insert(trimmed.to_owned());
        }
    }
    for t in tuples {
        match (
            t.object.object_type.as_str(),
            t.object.object_id.as_str(),
            t.relation.as_str(),
        ) {
            ("tenant", obj_id, "admin") if obj_id == tenant_slug => {
                roles.insert("iam:admin".to_owned());
                roles.insert("wally:admin".to_owned());
            }
            ("app", "wally-west", rel @ ("admin" | "operator" | "viewer")) => {
                roles.insert(format!("wally:{rel}"));
            }
            ("app", other_ns, rel @ ("admin" | "operator" | "viewer")) => {
                roles.insert(format!("{other_ns}:{rel}"));
            }
            ("perm", "wally-west", rel) => {
                roles.insert(format!("wally:{}", rel.replace('_', ":")));
            }
            ("perm", other_ns, rel) => {
                roles.insert(format!("{other_ns}:{}", rel.replace('_', ":")));
            }
            _ => {}
        }
    }
    roles.into_iter().collect()
}

pub async fn resolve_principal_direct_roles(
    state: &IamAppState,
    tenant_id: TenantId,
    tenant_slug: &str,
    principal_id: PrincipalId,
    base_scopes: &[String],
) -> Result<Vec<String>, KernelError> {
    let tuples = state
        .authz_engine
        .list_subject_tuples(tenant_id, "user", &principal_id.as_uuid().to_string())
        .await?;
    Ok(merge_direct_roles(tenant_slug, base_scopes, &tuples))
}

/// Derives `(role, permissions)` for `UserAdminDto` from active Zanzibar tuples.
#[must_use]
pub fn derive_role_and_permissions(
    tenant_slug: &str,
    tuples: &[RelationTuple],
) -> (String, Vec<String>) {
    let mut has_tenant_admin = false;
    let mut has_wally_admin = false;
    let mut has_wally_operator = false;
    let mut has_explicit_wally_perm = false;
    let mut perms = BTreeSet::new();

    for t in tuples {
        match (
            t.object.object_type.as_str(),
            t.object.object_id.as_str(),
            t.relation.as_str(),
        ) {
            ("tenant", obj_id, "admin") if obj_id == tenant_slug => {
                has_tenant_admin = true;
                perms.insert("iam:admin".to_owned());
            }
            ("app", "wally-west", "admin") => has_wally_admin = true,
            ("app", "wally-west", "operator") => has_wally_operator = true,
            ("perm", "wally-west", rel) => {
                has_explicit_wally_perm = true;
                perms.insert(format!("wally:{}", rel.replace('_', ":")));
            }
            ("perm", other_ns, rel) => {
                perms.insert(format!("{other_ns}:{}", rel.replace('_', ":")));
            }
            _ => {}
        }
    }

    let role = if has_tenant_admin || has_wally_admin {
        "admin"
    } else if has_wally_operator {
        "operator"
    } else {
        "viewer"
    };

    if role == "admin" && !has_explicit_wally_perm {
        for p in ADMIN_DEFAULT_PERMISSIONS {
            perms.insert((*p).to_owned());
        }
    }

    (role.to_owned(), perms.into_iter().collect())
}

pub fn build_role_and_permission_tuples(
    tenant_slug: &str,
    principal_id: PrincipalId,
    role: &str,
    permissions: &[String],
) -> Result<Vec<TupleMutation>, KernelError> {
    let canonical_role = normalize_role(role)?;
    let subject = format!("user:{}", principal_id.as_uuid());
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    let mut push_unique = |object: &str, relation: &str| -> Result<(), KernelError> {
        let item = TupleMutation::parse_raw(object, relation, &subject, None)?;
        if seen.insert((item.object.clone(), item.relation.clone())) {
            out.push(item);
        }
        Ok(())
    };

    match canonical_role {
        "admin" => {
            push_unique(&format!("tenant:{tenant_slug}"), "admin")?;
            push_unique("app:wally-west", "admin")?;
        }
        "operator" => push_unique("app:wally-west", "operator")?,
        _ => push_unique("app:wally-west", "viewer")?,
    }

    for raw_perm in permissions {
        let p = raw_perm.trim();
        if p.is_empty()
            || p.len() > 96
            || !p.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b':')
            })
        {
            return Err(KernelError::validation_field(
                "permissions",
                format!("invalid permission identifier '{p}'"),
            ));
        }

        if p == "iam:admin" {
            push_unique(&format!("tenant:{tenant_slug}"), "admin")?;
        } else if let Some(role_rel) = p
            .strip_prefix("wally:")
            .filter(|r| matches!(*r, "admin" | "operator" | "viewer"))
        {
            push_unique("app:wally-west", role_rel)?;
        } else if let Some(rest) = p.strip_prefix("wally:") {
            validate_perm_rest(rest)?;
            push_unique("perm:wally-west", &rest.replace(':', "_"))?;
        } else if let Some((ns, rest)) = p.split_once(':') {
            if ns.is_empty() || !ns.as_bytes()[0].is_ascii_lowercase() {
                return Err(KernelError::validation_field(
                    "permissions",
                    format!("invalid permission namespace '{ns}'"),
                ));
            }
            validate_perm_rest(rest)?;
            push_unique(&format!("perm:{ns}"), &rest.replace(':', "_"))?;
        } else {
            return Err(KernelError::validation_field(
                "permissions",
                format!("permission '{p}' must contain ':'"),
            ));
        }
    }

    Ok(out)
}

fn validate_perm_rest(rest: &str) -> Result<(), KernelError> {
    if rest.is_empty()
        || rest.starts_with(':')
        || rest.ends_with(':')
        || rest.contains("::")
        || rest.contains('-')
    {
        return Err(KernelError::validation_field(
            "permissions",
            format!("invalid permission action '{rest}'"),
        ));
    }
    Ok(())
}

#[must_use]
pub fn tuples_to_delete_mutations(tuples: &[RelationTuple]) -> Vec<TupleMutation> {
    tuples
        .iter()
        .map(|t| TupleMutation {
            object: t.object.clone(),
            relation: t.relation.clone(),
            subject: t.subject.clone(),
            caveat: t.caveat.clone(),
            expires_at: t.expires_at,
        })
        .collect()
}
