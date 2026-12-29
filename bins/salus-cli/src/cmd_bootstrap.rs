use std::fs;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kernel_pqc::fill_os_random;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::cli_args::BootstrapApplyOpts;
use crate::cmd_quickstart::{
    BootstrapManifest, BootstrapUserSpec, ClientAppSpec, RootBootstrapSpec, TargetTenantSpec,
    emit_consumer_cred_files,
};
use crate::{
    CliError, build_http_client, http_get_json, http_post_json, login_tier0_admin,
    wait_for_readiness,
};

pub async fn run_bootstrap_apply(opts: BootstrapApplyOpts) -> Result<(), CliError> {
    let manifest: BootstrapManifest = serde_json::from_str(&fs::read_to_string(&opts.file)?)?;
    let base = opts.url.trim_end_matches('/').to_owned();
    let client = build_http_client(opts.ca_cert.as_deref(), 15)?;

    wait_for_readiness(&client, &base).await?;

    let root_pw = resolve_root_password(&manifest.root, &opts.setup_token);
    let boot_req = json!({
        "org_name": manifest.root.org_name, "tenant_slug": manifest.root.tenant_slug,
        "admin_email": manifest.root.admin_email, "admin_password": root_pw.as_str(),
        "admin_display_name": manifest.root.admin_display_name, "setup_token": opts.setup_token.trim(),
    });
    let (boot_st, _, _) = http_post_json(
        &client,
        &format!("{base}/api/v1/bootstrap"),
        &[("x-bootstrap-token", opts.setup_token.trim())],
        &boot_req,
    )
    .await?;
    let root_status = match boot_st {
        StatusCode::CREATED => "created",
        StatusCode::CONFLICT => "already_bootstrapped",
        other => return Err(CliError::Http(format!("bootstrap returned {other}"))),
    };

    let ck = login_tier0_admin(
        &client,
        &base,
        &manifest.root.tenant_slug,
        &manifest.root.admin_email,
        &root_pw,
    )
    .await?;

    let tid = ensure_tenant(&client, &base, &ck, &manifest.tenant).await?;
    let web = ensure_app(&client, &base, &ck, &tid, &manifest.oidc_web_app).await?;
    let s2s = ensure_app(&client, &base, &ck, &tid, &manifest.s2s_pqc_app).await?;

    let mut users_out = Vec::with_capacity(manifest.users.len());
    for u in &manifest.users {
        users_out.push(ensure_user(&client, &base, &ck, &tid, u).await?);
    }

    let artifacts = match opts.out_creds.as_deref() {
        Some(dir) => emit_consumer_cred_files(dir, &base, &tid, &manifest, &web, &s2s, &users_out)?,
        None => Vec::new(),
    };

    println!(
        "{}",
        json!({
            "status": "applied", "root_bootstrap": root_status, "tenant_id": tid,
            "tenant_slug": manifest.tenant.slug, "issuer": format!("{base}/t/{}", manifest.tenant.slug),
            "oidc_web_client_id": web.0, "s2s_pqc_client_id": s2s.0,
            "users_count": users_out.len(), "artifacts_written": artifacts,
        })
    );
    Ok(())
}

fn resolve_root_password(root: &RootBootstrapSpec, setup_token: &str) -> Zeroizing<String> {
    if let Some(pw) = root.admin_password.as_ref().filter(|s| s.len() >= 12) {
        return Zeroizing::new(pw.clone());
    }
    if let Ok(pw) = std::env::var("SALUS_ROOT_ADMIN_PASSWORD")
        && pw.len() >= 12
    {
        return Zeroizing::new(pw);
    }
    let mut h = Sha3_256::new();
    h.update(b"salus-cli-root-admin-pw-v1:");
    h.update(setup_token.trim().as_bytes());
    h.update(b":");
    h.update(root.admin_email.trim().to_ascii_lowercase().as_bytes());
    let digest = h.finalize();
    let mut d = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&digest);
    Zeroizing::new(format!("Salus!{}#9A", URL_SAFE_NO_PAD.encode(&d[..24])))
}

async fn ensure_tenant(
    client: &Client,
    base: &str,
    ck: &str,
    s: &TargetTenantSpec,
) -> Result<String, CliError> {
    let (_, list) = http_get_json(
        client,
        &format!("{base}/api/v1/tenants?page=1&limit=100"),
        Some(ck),
    )
    .await?;
    if let Some(id) = list["data"].as_array().and_then(|arr| {
        arr.iter()
            .find(|item| item["slug"].as_str() == Some(s.slug.as_str()))
            .and_then(|item| item["id"].as_str().map(str::to_owned))
    }) {
        return Ok(id);
    }
    let req = json!({
        "slug": s.slug,
        "display_name": s.display_name,
        "allow_self_registration": s.allow_self_registration,
        "session_ttl_seconds": s.session_ttl_seconds.unwrap_or(28_800),
        "bot_defense_mode": s.bot_defense_mode.as_deref().unwrap_or("sovereign_lan_offline"),
    });
    let (st, _, b) = http_post_json(
        client,
        &format!("{base}/api/v1/tenants"),
        &[("cookie", ck)],
        &req,
    )
    .await?;
    if st != StatusCode::CREATED {
        return Err(CliError::Http(format!("create tenant returned {st}")));
    }
    b["id"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| CliError::Http("missing tenant id".into()))
}

pub(crate) fn match_existing_app_client_id(list: &Value, s: &ClientAppSpec) -> Option<String> {
    let arr = list["data"].as_array()?;
    arr.iter()
        .find(|item| item["name"].as_str() == Some(s.name.as_str()))
        .or_else(|| {
            arr.iter().find(|item| {
                item["name"].is_null() && item["app_kind"].as_str() == Some(s.app_kind.as_str())
            })
        })
        .and_then(|item| item["client_id"].as_str().map(str::to_owned))
}

async fn ensure_app(
    client: &Client,
    base: &str,
    ck: &str,
    tid: &str,
    s: &ClientAppSpec,
) -> Result<(String, Option<String>), CliError> {
    let list_url = format!("{base}/api/v1/tenants/{tid}/apps?page=1&limit=100");
    let (_, list) = http_get_json(client, &list_url, Some(ck)).await?;
    if let Some(cid) = match_existing_app_client_id(&list, s) {
        return Ok((cid, None));
    }
    let req = json!({
        "name": s.name, "app_kind": s.app_kind, "redirect_uris": s.redirect_uris,
        "allowed_grant_types": s.allowed_grant_types, "allowed_audiences": s.allowed_audiences,
        "allowed_scopes": s.allowed_scopes, "require_dpop": s.require_dpop,
        "first_party_skip_consent": s.first_party_skip_consent.unwrap_or(true),
    });
    let (st, _, b) = http_post_json(
        client,
        &format!("{base}/api/v1/tenants/{tid}/apps"),
        &[("cookie", ck)],
        &req,
    )
    .await?;
    if st != StatusCode::CREATED {
        return Err(CliError::Http(format!(
            "create app '{}' returned {st}",
            s.name
        )));
    }
    Ok((
        b["client_id"].as_str().unwrap_or_default().to_owned(),
        b["client_secret_once"].as_str().map(str::to_owned),
    ))
}

async fn ensure_user(
    client: &Client,
    base: &str,
    ck: &str,
    tid: &str,
    u: &BootstrapUserSpec,
) -> Result<Value, CliError> {
    let mut perms = u.permissions.clone();
    let role = match u.role.trim() {
        "admin" => "admin",
        "operator" => "operator",
        "viewer" => "viewer",
        r if r.ends_with(":admin") => {
            for p in ["iam:admin", r] {
                if !perms.iter().any(|x| x == p) {
                    perms.push(p.to_owned());
                }
            }
            "admin"
        }
        r if r.contains(':') => {
            if !perms.iter().any(|x| x == r) {
                perms.push(r.to_owned());
            }
            "operator"
        }
        _ => "viewer",
    };
    let pw = match u.password.as_ref().filter(|s| s.len() >= 12) {
        Some(p) => Zeroizing::new(p.clone()),
        None => {
            let mut rnd = Zeroizing::new([0u8; 18]);
            fill_os_random(rnd.as_mut());
            Zeroizing::new(format!("Salus!{}#7Q", URL_SAFE_NO_PAD.encode(*rnd)))
        }
    };
    let req = json!({ "email": u.email, "display_name": u.display_name, "password": pw.as_str(), "role": role, "permissions": perms });
    let (st, _, _) = http_post_json(
        client,
        &format!("{base}/api/v1/tenants/{tid}/users"),
        &[("cookie", ck)],
        &req,
    )
    .await?;
    match st {
        StatusCode::CREATED => Ok(
            json!({ "email": u.email, "role": role, "permissions": perms, "initial_password": pw.as_str(), "status": "created" }),
        ),
        StatusCode::CONFLICT => Ok(
            json!({ "email": u.email, "role": role, "permissions": perms, "status": "already_exists" }),
        ),
        _ => Err(CliError::Http(format!(
            "create user '{}' returned {st}",
            u.email
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn wally_manifest_allowed_audiences_s2s_env_and_name_idempotency() {
        let raw = include_str!("../../../examples/wally-west-bootstrap.json");
        let m: BootstrapManifest = serde_json::from_str(raw).unwrap();
        let expected_aud = vec!["wally-west-api".to_owned(), "sovereign-iam-api".to_owned()];
        assert_eq!(m.oidc_web_app.allowed_audiences, expected_aud);
        assert_eq!(m.s2s_pqc_app.allowed_audiences, expected_aud);

        let named = json!({"data":[{"name":"other","app_kind":"s2s_pqc_service","client_id":"c1"},{"name":"wally-west-s2s-pqc","app_kind":"s2s_pqc_service","client_id":"c2"}]});
        assert_eq!(
            match_existing_app_client_id(&named, &m.s2s_pqc_app).as_deref(),
            Some("c2")
        );

        let dir = std::env::temp_dir().join(format!("salus-wally-ut-{}", Uuid::now_v7()));
        let files = emit_consumer_cred_files(
            &dir,
            "http://127.0.0.1:8460",
            "tid-1",
            &m,
            &("cid_web".into(), Some("sec_web".into())),
            &("cid_s2s".into(), Some("sec_s2s".into())),
            &[],
        )
        .unwrap();
        assert_eq!(files.len(), 3);
        let expected_s2s = "SALUS_S2S_ISSUER=http://127.0.0.1:8460/t/wally\n\
            SALUS_S2S_CLIENT_ID=cid_s2s\nSALUS_S2S_CLIENT_SECRET=sec_s2s\n\
            SALUS_S2S_AUDIENCE=wally-west-api\n\
            WALLY_SALUS_ISSUER_URL=http://127.0.0.1:8460/t/wally\n\
            WALLY_SALUS_AUDIENCE=wally-west-api\n\
            WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api\n\
            WALLY_SALUS_CLIENT_ID=cid_s2s\nWALLY_SALUS_CLIENT_SECRET=sec_s2s\n\
            WALLY_SALUS_REQUIRED=true\n";
        assert_eq!(
            fs::read_to_string(dir.join("wally-s2s.env")).unwrap(),
            expected_s2s
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
