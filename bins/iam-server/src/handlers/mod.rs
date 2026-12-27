pub mod api_docs;
pub mod audit;
pub mod authn;
pub mod authz_audit;
pub mod client_apps;
pub mod defense_discovery;
pub mod federation_scim;
pub mod hosted_consent;
pub mod hosted_login;
pub(crate) mod hosted_par;
pub mod oauth21;
pub mod oauth21_tokens;
pub mod oidc_discovery;
pub mod oidc_userinfo;
pub mod passkeys;
pub mod probes_pqc;
pub mod scim;
pub mod tenants;
pub mod users_admin;
pub(crate) mod users_admin_mutations;
pub(crate) mod users_admin_roles;

use std::sync::Arc;

use axum::Router;
use axum::middleware;
use axum::routing::{delete, get, patch, post, put};
use kernel_observability::correlation_middleware;

use crate::auth_dpop::dpop_request_meta_middleware;
use crate::state::IamAppState;

/// Builds the full `:8460` REST / OIDC / OAuth 2.1 / Hosted UI / SCIM 2.0 / AuthZ Axum router.
pub fn build_rest_router(state: Arc<IamAppState>) -> Router {
    Router::new()
        .route("/docs", get(api_docs::get_api_docs_portal))
        .route("/openapi.yaml", get(api_docs::get_openapi_yaml))
        .route("/api/v1/openapi.yaml", get(api_docs::get_openapi_yaml))
        .route("/health", get(probes_pqc::get_health))
        .route("/ready", get(probes_pqc::get_ready))
        .route("/api/v1/pqc/posture", get(probes_pqc::get_pqc_posture))
        .route("/api/v1/pqc/cbom", get(probes_pqc::get_pqc_cbom))
        .route("/api/v1/bootstrap", post(tenants::bootstrap_root_tenant))
        .route(
            "/api/v1/tenants",
            get(tenants::list_tenants).post(tenants::create_tenant),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/apps",
            get(client_apps::list_client_apps).post(client_apps::create_client_app),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/apps/{client_id}",
            patch(client_apps::update_client_app)
                .delete(client_apps::delete_client_app)
                .post(client_apps::post_client_app_action),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/users",
            get(users_admin::list_tenant_users).post(users_admin::create_tenant_user),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/users/{principal_id}",
            patch(users_admin::update_tenant_user).delete(users_admin::delete_tenant_user),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/keys:rotate",
            post(client_apps::rotate_tenant_keys),
        )
        .route(
            "/api/v1/defense/challenge",
            post(defense_discovery::issue_defense_challenge),
        )
        .route(
            "/api/v1/defense/verify",
            post(defense_discovery::verify_defense_proof),
        )
        .route(
            "/t/{tenant_slug}/.well-known/openid-configuration",
            get(oidc_discovery::get_oidc_discovery),
        )
        .route(
            "/t/{tenant_slug}/.well-known/jwks.json",
            get(oidc_discovery::get_standard_jwks),
        )
        .route(
            "/t/{tenant_slug}/.well-known/pqc-jwks.json",
            get(oidc_discovery::get_pqc_jwks),
        )
        .route(
            "/t/{tenant_slug}/login",
            get(hosted_login::get_hosted_login).post(hosted_login::post_hosted_login),
        )
        .route(
            "/t/{tenant_slug}/consent",
            get(hosted_consent::get_hosted_consent).post(hosted_consent::post_hosted_consent),
        )
        .route(
            "/t/{tenant_slug}/authn/register",
            post(authn::register_local_principal),
        )
        .route(
            "/t/{tenant_slug}/authn/login",
            post(authn::login_local_principal),
        )
        .route("/t/{tenant_slug}/authn/logout", post(authn::logout_session))
        .route("/t/{tenant_slug}/authn/me", get(authn::get_current_me))
        .route(
            "/t/{tenant_slug}/authn/passkeys/register/begin",
            post(passkeys::begin_passkey_register),
        )
        .route(
            "/t/{tenant_slug}/authn/passkeys/register/finish",
            post(passkeys::finish_passkey_register),
        )
        .route(
            "/t/{tenant_slug}/authn/passkeys/authenticate/begin",
            post(passkeys::begin_passkey_auth),
        )
        .route(
            "/t/{tenant_slug}/authn/passkeys/authenticate/finish",
            post(passkeys::finish_passkey_auth),
        )
        .merge(oauth_scim_and_authz_routes())
        .layer(middleware::from_fn(correlation_middleware))
        .layer(middleware::from_fn(dpop_request_meta_middleware))
        .with_state(state)
}

fn oauth_scim_and_authz_routes() -> Router<Arc<IamAppState>> {
    Router::new()
        .route("/t/{tenant_slug}/oauth2/par", post(oauth21::handle_par))
        .route(
            "/t/{tenant_slug}/oauth2/authorize",
            get(oauth21::handle_authorize),
        )
        .route("/t/{tenant_slug}/oauth2/token", post(oauth21::handle_token))
        .route(
            "/t/{tenant_slug}/oauth2/userinfo",
            get(oidc_userinfo::handle_userinfo).post(oidc_userinfo::handle_userinfo),
        )
        .route(
            "/t/{tenant_slug}/oauth2/introspect",
            post(oauth21::handle_introspect),
        )
        .route(
            "/t/{tenant_slug}/oauth2/revoke",
            post(oauth21::handle_revoke),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/idps",
            get(federation_scim::list_upstream_idps).post(federation_scim::create_upstream_idp),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/scim/tokens",
            post(scim::create_scim_token),
        )
        .route(
            "/t/{tenant_slug}/federation/{idp_id}/exchange",
            post(federation_scim::exchange_federated_assertion),
        )
        .route(
            "/t/{tenant_slug}/scim/v2/Users",
            get(scim::scim_list_users).post(scim::scim_create_user),
        )
        .route(
            "/t/{tenant_slug}/scim/v2/Users/{user_id}",
            patch(scim::scim_patch_user).delete(scim::scim_delete_user),
        )
        .route(
            "/t/{tenant_slug}/scim/v2/Groups",
            get(scim::scim_list_groups).post(scim::scim_create_group),
        )
        .route(
            "/t/{tenant_slug}/scim/v2/Groups/{group_id}",
            delete(scim::scim_delete_group),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/authz/schema",
            put(authz_audit::publish_authz_schema),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/authz/tuples:write",
            post(authz_audit::write_authz_tuples),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/authz/check",
            post(authz_audit::check_permission),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/authz/batch-check",
            post(authz_audit::batch_check_permissions),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/authz/expand",
            post(audit::expand_permission_tree),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/authz/list-objects",
            post(audit::list_authorized_objects),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/audit/anchors",
            get(audit::list_worm_audit_anchors),
        )
}

/// Builds the loopback `:8462` Prometheus metrics & health router.
pub fn build_metrics_router(state: Arc<IamAppState>) -> Router {
    Router::new()
        .route("/metrics", get(probes_pqc::get_prometheus_metrics))
        .route("/health", get(probes_pqc::get_health))
        .route("/ready", get(probes_pqc::get_ready))
        .with_state(state)
}
