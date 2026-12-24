#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use bc_federation_scim::{
    CreateIdentityProviderInput, DeterministicUpstreamVerifier, FederatedExchangeInput,
    FederationService, InMemoryFederationRepository, OffboardBridgeSummary,
    PrincipalDirectoryBridgePort, ProviderKind, SCIM_CORE_GROUP_SCHEMA, SCIM_CORE_USER_SCHEMA,
    SCIM_PATCH_OP_SCHEMA, ScimGroupMemberDto, ScimGroupResource, ScimPatchOp, ScimPatchRequest,
    ScimProvisioningService, ScimUserResource, SimulatedUpstreamAssertion, UpstreamVerifiedSubject,
    build_safe_ldap_user_filter, escape_ldap_dn_value, escape_ldap_filter_value,
};
use kernel_outbox::{InMemoryOutboxRepository, OutboxPort};
use kernel_types::{CorrelationId, KernelError, PrincipalId, TenantId};

type UserProfile = (String, Option<String>, bool);

#[derive(Default)]
struct MockDirectoryBridge {
    users: RwLock<HashMap<(TenantId, PrincipalId), UserProfile>>,
    offboard_calls: RwLock<Vec<(TenantId, PrincipalId, String)>>,
}

impl MockDirectoryBridge {
    fn seed_local_user(&self, tenant_id: TenantId, email: &str) -> PrincipalId {
        let pid = PrincipalId::new();
        self.users
            .write()
            .unwrap()
            .insert((tenant_id, pid), (email.to_ascii_lowercase(), None, true));
        pid
    }
}

#[async_trait]
impl PrincipalDirectoryBridgePort for MockDirectoryBridge {
    async fn find_principal_by_email(
        &self,
        tenant_id: TenantId,
        email_normalized: &str,
    ) -> Result<Option<PrincipalId>, KernelError> {
        Ok(self
            .users
            .read()
            .unwrap()
            .iter()
            .find(|((tid, _), (email, _, _))| *tid == tenant_id && email == email_normalized)
            .map(|((_, pid), _)| *pid))
    }

    async fn get_principal_profile(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
    ) -> Result<Option<(String, Option<String>, bool)>, KernelError> {
        Ok(self
            .users
            .read()
            .unwrap()
            .get(&(tenant_id, principal_id))
            .cloned())
    }

    async fn provision_federated_principal(
        &self,
        tenant_id: TenantId,
        email: &str,
        display_name: Option<&str>,
    ) -> Result<PrincipalId, KernelError> {
        let pid = PrincipalId::new();
        self.users.write().unwrap().insert(
            (tenant_id, pid),
            (
                email.to_ascii_lowercase(),
                display_name.map(ToOwned::to_owned),
                true,
            ),
        );
        Ok(pid)
    }

    async fn offboard_principal_atomically(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        reason: &str,
        _correlation_id: CorrelationId,
    ) -> Result<OffboardBridgeSummary, KernelError> {
        if let Some(entry) = self
            .users
            .write()
            .unwrap()
            .get_mut(&(tenant_id, principal_id))
        {
            entry.2 = false;
        }
        self.offboard_calls
            .write()
            .unwrap()
            .push((tenant_id, principal_id, reason.to_owned()));
        Ok(OffboardBridgeSummary {
            revoked_artifacts: 4,
            removed_tuples: 2,
        })
    }
}

#[tokio::test]
async fn anti_auto_merge_ldap_rfc4515_escape_and_scim_atomic_offboarding() {
    let tenant_id = TenantId::new();
    let repo = Arc::new(InMemoryFederationRepository::new());
    let verifier = Arc::new(DeterministicUpstreamVerifier::new());
    let directory = Arc::new(MockDirectoryBridge::default());
    let outbox = Arc::new(InMemoryOutboxRepository::new());

    let fed_svc = FederationService::new(repo.clone(), verifier.clone(), directory.clone());
    let scim_svc = ScimProvisioningService::new(repo.clone(), directory.clone(), outbox.clone());

    // 1. auto_merge_by_email = true MUST fail with 422 AUTO_MERGE_FORBIDDEN
    let bad_idp = CreateIdentityProviderInput {
        tenant_id,
        provider_kind: ProviderKind::EntraOidcScim,
        name: "Bad Entra".to_owned(),
        enabled: true,
        issuer_or_ldaps_url: "https://login.microsoftonline.com/tenant/v2.0".to_owned(),
        client_id_or_bind_dn: "entra-client-1".to_owned(),
        base_dn: None,
        ldap_user_filter_template: None,
        hosted_domain: None,
        require_email_verified: true,
        allowed_github_orgs: vec![],
        scopes: vec![],
        pkce_s256_required: true,
        immutable_subject_claim: Some("oid".to_owned()),
        auto_merge_by_email: true,
        secret_vault_ref: "vault://sovereign-iam/entra/secret".to_owned(),
        scim_bearer_vault_ref: None,
        tls_ca_bundle_vault_ref: None,
    };
    let err_422 = fed_svc.register_idp(bad_idp).await.unwrap_err();
    assert_eq!(err_422.status_code(), 422);

    // 2. Strict RFC 4514 DN + RFC 4515 Search Filter escaping blocks LDAP injection
    assert_eq!(
        escape_ldap_filter_value("alice*)(|(uid=*)\0"),
        "alice\\2a\\29\\28|\\28uid=\\2a\\29\\00"
    );
    assert_eq!(
        escape_ldap_dn_value(" #admin,CN=Root "),
        "\\ #admin\\,CN=Root\\ "
    );
    let safe_filter = build_safe_ldap_user_filter(
        "(&(objectClass=user)(sAMAccountName={username}))",
        "bob*)(uid=*",
    )
    .unwrap();
    assert_eq!(
        safe_filter,
        "(&(objectClass=user)(sAMAccountName=bob\\2a\\29\\28uid=\\2a))"
    );

    // 3. Seed local alice@corp.com and verify email-collision ATO is blocked with 409 CONFLICT
    let _local_alice = directory.seed_local_user(tenant_id, "alice@corp.com");
    let google_idp = fed_svc
        .register_idp(CreateIdentityProviderInput {
            tenant_id,
            provider_kind: ProviderKind::GoogleOidc,
            name: "Corp Google Workspace".to_owned(),
            enabled: true,
            issuer_or_ldaps_url: "https://accounts.google.com".to_owned(),
            client_id_or_bind_dn: "google-client-id".to_owned(),
            base_dn: None,
            ldap_user_filter_template: None,
            hosted_domain: Some("corp.com".to_owned()),
            require_email_verified: true,
            allowed_github_orgs: vec![],
            scopes: vec![],
            pkce_s256_required: true,
            immutable_subject_claim: Some("sub".to_owned()),
            auto_merge_by_email: false,
            secret_vault_ref: "vault://sovereign-iam/google/secret".to_owned(),
            scim_bearer_vault_ref: None,
            tls_ca_bundle_vault_ref: None,
        })
        .await
        .unwrap();

    let pkce_verifier = "v".repeat(48);
    verifier
        .register_assertion(SimulatedUpstreamAssertion {
            idp_id: google_idp.id,
            lookup_key: "code_alice_collision".to_owned(),
            expected_secret_or_verifier: pkce_verifier.clone(),
            subject: UpstreamVerifiedSubject {
                issuer: "https://accounts.google.com".to_owned(),
                immutable_sub: "google-sub-999111".to_owned(),
                email: Some("alice@corp.com".to_owned()),
                email_verified: true,
                hosted_domain: Some("corp.com".to_owned()),
                github_orgs: vec![],
                username: Some("alice".to_owned()),
                display_name: Some("Federated Alice".to_owned()),
                raw_claims: serde_json::json!({"sub": "google-sub-999111"}),
            },
        })
        .unwrap();

    let collision_err = fed_svc
        .exchange_federated_assertion(
            tenant_id,
            google_idp.id,
            FederatedExchangeInput {
                authorization_code: Some("code_alice_collision".to_owned()),
                code_verifier: Some(pkce_verifier.clone()),
                redirect_uri: Some("https://app.corp.com/cb".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(collision_err.status_code(), 409);

    // 4. Non-colliding SCIM 2.0 user provisioning + Group sync + PATCH active=false atomic offboarding
    let issued_token = scim_svc
        .issue_scim_token(tenant_id, Some(google_idp.id), "Entra SCIM", vec![], 90)
        .await
        .unwrap();
    scim_svc
        .authenticate_scim_token(
            tenant_id,
            &issued_token.raw_bearer_token,
            "scim:users:write",
        )
        .await
        .unwrap();

    let created_user = scim_svc
        .create_user(
            tenant_id,
            Some(google_idp.id),
            ScimUserResource {
                schemas: vec![SCIM_CORE_USER_SCHEMA.to_owned()],
                id: None,
                external_id: Some("entra-oid-777".to_owned()),
                user_name: "charlie@corp.com".to_owned(),
                display_name: Some("Charlie SRE".to_owned()),
                active: true,
            },
        )
        .await
        .unwrap();
    let charlie_pid = PrincipalId::from_uuid(created_user.id.unwrap());

    let group = scim_svc
        .upsert_group(
            tenant_id,
            Some(google_idp.id),
            ScimGroupResource {
                schemas: vec![SCIM_CORE_GROUP_SCHEMA.to_owned()],
                id: None,
                external_id: Some("grp-platform".to_owned()),
                display_name: "Platform Engineering".to_owned(),
                members: vec![ScimGroupMemberDto {
                    value: charlie_pid.as_uuid(),
                    display: Some("Charlie SRE".to_owned()),
                }],
                active: true,
            },
        )
        .await
        .unwrap();
    assert!(group.id.is_some());

    let patched = scim_svc
        .patch_user(
            tenant_id,
            charlie_pid,
            ScimPatchRequest {
                schemas: vec![SCIM_PATCH_OP_SCHEMA.to_owned()],
                operations: vec![ScimPatchOp {
                    op: "Replace".to_owned(),
                    path: Some("active".to_owned()),
                    value: serde_json::json!(false),
                }],
            },
            CorrelationId::new(),
        )
        .await
        .unwrap();
    assert!(!patched.active);
    assert_eq!(directory.offboard_calls.read().unwrap().len(), 1);
    assert_eq!(outbox.pending_lag().await.unwrap(), 1);
}
