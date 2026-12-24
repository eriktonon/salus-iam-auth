#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use bc_federation_scim::{SimulatedUpstreamAssertion, UpstreamVerifiedSubject};
use http::{Method, StatusCode};
use serde_json::json;

use crate::common::{bootstrap_and_login, make_test_state, send_json};

#[tokio::test]
async fn e2e_story3_anti_auto_merge_and_scim_v2_atomic_offboarding() {
    let (state, app) = make_test_state();
    let (tenant_id, cookie) = bootstrap_and_login(&app, "corp", "alice@corp.com").await;

    // STORY-3 AC-1: auto_merge_by_email=true rejected with 422 AUTO_MERGE_FORBIDDEN
    let (st_422, _, err_422) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tenant_id}/idps"),
        &[("cookie", &cookie)],
        Some(json!({
            "provider_kind": "google_oidc",
            "name": "Bad AutoMerge IdP",
            "enabled": true,
            "hosted_domain": "corp.com",
            "auto_merge_by_email": true,
            "secret_vault_ref": "vault://sovereign-iam/google/secret"
        })),
    )
    .await;
    assert_eq!(st_422, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err_422["error"], "AUTO_MERGE_FORBIDDEN");

    // Compliant Google Workspace IdP & email-collision ATO blocked with 409 CONFLICT
    let (st, _, idp) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tenant_id}/idps"),
        &[("cookie", &cookie)],
        Some(json!({
            "provider_kind": "google_oidc",
            "name": "Corp Google Workspace",
            "enabled": true,
            "issuer_or_ldaps_url": "https://accounts.google.com",
            "hosted_domain": "corp.com",
            "auto_merge_by_email": false,
            "secret_vault_ref": "vault://sovereign-iam/google/secret"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let idp_id = uuid::Uuid::parse_str(idp["id"].as_str().unwrap()).unwrap();
    let pkce_ver = "k".repeat(48);
    state
        .upstream_verifier
        .register_assertion(SimulatedUpstreamAssertion {
            idp_id,
            lookup_key: "code_ato".to_owned(),
            expected_secret_or_verifier: pkce_ver.clone(),
            subject: UpstreamVerifiedSubject {
                issuer: "https://accounts.google.com".to_owned(),
                immutable_sub: "goog-sub-ato-99".to_owned(),
                email: Some("alice@corp.com".to_owned()),
                email_verified: true,
                hosted_domain: Some("corp.com".to_owned()),
                github_orgs: vec![],
                username: None,
                display_name: Some("Attacker Alice".to_owned()),
                raw_claims: json!({}),
            },
        })
        .unwrap();

    let (st_409, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/t/corp/federation/{idp_id}/exchange"),
        &[],
        Some(json!({
            "authorization_code": "code_ato",
            "code_verifier": pkce_ver
        })),
    )
    .await;
    assert_eq!(st_409, StatusCode::CONFLICT);

    // STORY-3 AC-2: SCIM 2.0 user + group sync + PATCH active=false atomic offboarding + Outbox event
    let (_, _, scim_tok) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tenant_id}/scim/tokens"),
        &[("cookie", &cookie)],
        Some(json!({ "name": "Entra SCIM", "idp_id": idp_id })),
    )
    .await;
    let scim_bearer = format!("Bearer {}", scim_tok["raw_bearer_token"].as_str().unwrap());

    let (st_u, _, scim_u) = send_json(
        &app,
        Method::POST,
        "/t/corp/scim/v2/Users",
        &[("authorization", &scim_bearer)],
        Some(json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "entra-oid-555",
            "userName": "dave@corp.com",
            "displayName": "Dave Dev",
            "active": true
        })),
    )
    .await;
    assert_eq!(st_u, StatusCode::CREATED);
    let dave_id = scim_u["id"].as_str().unwrap().to_owned();

    let (st_g, _, _) = send_json(
        &app,
        Method::POST,
        "/t/corp/scim/v2/Groups",
        &[("authorization", &scim_bearer)],
        Some(json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "grp-sre",
            "displayName": "SRE Platform",
            "members": [{ "value": dave_id }],
            "active": true
        })),
    )
    .await;
    assert_eq!(st_g, StatusCode::CREATED);

    let (st_patch, _, patched_u) = send_json(
        &app,
        Method::PATCH,
        &format!("/t/corp/scim/v2/Users/{dave_id}"),
        &[("authorization", &scim_bearer)],
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "Replace", "path": "active", "value": false }]
        })),
    )
    .await;
    assert_eq!(st_patch, StatusCode::OK);
    assert_eq!(patched_u["active"], false);
    assert!(state.outbox.pending_lag().await.unwrap() >= 1);
}
