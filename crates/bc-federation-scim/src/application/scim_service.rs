use std::sync::Arc;

use chrono::Utc;
use kernel_outbox::{CloudEventV1, OutboxPort};
use kernel_types::{CorrelationId, KernelError, PrincipalId, TenantId};
use uuid::Uuid;

use crate::application::scim_tokens::{
    issue_scim_bearer_token, scim_list_groups, scim_upsert_group, verify_scim_bearer_token,
};
use crate::domain::models::{LinkedIdentityRecord, ProvisioningSource};
use crate::domain::ports::{FederationRepository, PrincipalDirectoryBridgePort};
use crate::domain::scim_models::{
    IssuedScimBearerToken, SCIM_CORE_USER_SCHEMA, SCIM_LIST_RESPONSE_SCHEMA, ScimGroupResource,
    ScimListResponse, ScimPatchRequest, ScimTokenRecord, ScimUserResource,
};

/// SCIM 2.0 RFC 7643/7644 Provisioning & Atomic Offboarding Service (`AD-07` / `AD-09`).
#[derive(Clone)]
pub struct ScimProvisioningService {
    repo: Arc<dyn FederationRepository>,
    directory: Arc<dyn PrincipalDirectoryBridgePort>,
    outbox: Arc<dyn OutboxPort>,
}

impl ScimProvisioningService {
    #[must_use]
    pub fn new(
        repo: Arc<dyn FederationRepository>,
        directory: Arc<dyn PrincipalDirectoryBridgePort>,
        outbox: Arc<dyn OutboxPort>,
    ) -> Self {
        Self {
            repo,
            directory,
            outbox,
        }
    }

    pub async fn issue_scim_token(
        &self,
        tenant_id: TenantId,
        idp_id: Option<Uuid>,
        name: &str,
        scopes: Vec<String>,
        ttl_days: i64,
    ) -> Result<IssuedScimBearerToken, KernelError> {
        issue_scim_bearer_token(&*self.repo, tenant_id, idp_id, name, scopes, ttl_days).await
    }

    pub async fn authenticate_scim_token(
        &self,
        tenant_id: TenantId,
        raw_bearer: &str,
        required_scope: &str,
    ) -> Result<ScimTokenRecord, KernelError> {
        verify_scim_bearer_token(&*self.repo, tenant_id, raw_bearer, required_scope).await
    }

    /// Provisions a SCIM 2.0 User linked by immutable `externalId` (never auto-merging existing emails).
    pub async fn create_user(
        &self,
        tenant_id: TenantId,
        idp_id: Option<Uuid>,
        req: ScimUserResource,
    ) -> Result<ScimUserResource, KernelError> {
        let email_norm = req.user_name.trim().to_ascii_lowercase();
        if email_norm.len() < 3 {
            return Err(KernelError::validation("SCIM userName is required"));
        }
        if self
            .directory
            .find_principal_by_email(tenant_id, &email_norm)
            .await?
            .is_some()
        {
            return Err(KernelError::Conflict(
                "SCIM userName collides with existing principal; auto-merge forbidden (AD-07)"
                    .to_owned(),
            ));
        }
        let principal_id = self
            .directory
            .provision_federated_principal(tenant_id, &email_norm, req.display_name.as_deref())
            .await?;
        let external_id = req
            .external_id
            .clone()
            .unwrap_or_else(|| principal_id.as_uuid().to_string());
        if let Some(bound_idp) = idp_id {
            let now = Utc::now();
            let link = LinkedIdentityRecord {
                id: Uuid::now_v7(),
                tenant_id,
                idp_id: bound_idp,
                principal_id,
                issuer: format!("scim://{bound_idp}"),
                immutable_sub: external_id.clone(),
                scim_external_id: Some(external_id.clone()),
                external_username: Some(email_norm.clone()),
                external_email: Some(email_norm.clone()),
                external_display_name: req.display_name.clone(),
                provisioning_source: ProvisioningSource::ScimV2.as_str().to_owned(),
                active: req.active,
                last_authenticated_at: None,
                deprovisioned_at: (!req.active).then_some(now),
                created_at: now,
            };
            self.repo
                .save_linked_identity(link, serde_json::json!({"source": "scim_v2"}))
                .await?;
        }
        Ok(ScimUserResource {
            schemas: vec![SCIM_CORE_USER_SCHEMA.to_owned()],
            id: Some(principal_id.as_uuid()),
            external_id: Some(external_id),
            user_name: email_norm,
            display_name: req.display_name,
            active: req.active,
        })
    }

    pub async fn list_users(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<ScimListResponse<ScimUserResource>, KernelError> {
        let (links, total) = self
            .repo
            .list_linked_identities(tenant_id, page.max(1), limit.clamp(1, 100))
            .await?;
        let resources: Vec<ScimUserResource> = links
            .into_iter()
            .map(|l| ScimUserResource {
                schemas: vec![SCIM_CORE_USER_SCHEMA.to_owned()],
                id: Some(l.principal_id.as_uuid()),
                external_id: l.scim_external_id.or(Some(l.immutable_sub)),
                user_name: l
                    .external_email
                    .or(l.external_username)
                    .unwrap_or_else(|| l.principal_id.as_uuid().to_string()),
                display_name: l.external_display_name,
                active: l.active,
            })
            .collect();
        let count = u32::try_from(resources.len()).unwrap_or(0);
        Ok(ScimListResponse {
            schemas: vec![SCIM_LIST_RESPONSE_SCHEMA.to_owned()],
            total_results: total,
            start_index: 1,
            items_per_page: count,
            resources,
        })
    }

    /// Applies an RFC 7644 SCIM `PATCH` on a user; `active=false` triggers atomic offboarding + Outbox event.
    pub async fn patch_user(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        patch: ScimPatchRequest,
        correlation_id: CorrelationId,
    ) -> Result<ScimUserResource, KernelError> {
        let (email, current_display, current_active) = self
            .directory
            .get_principal_profile(tenant_id, principal_id)
            .await?
            .ok_or_else(|| KernelError::NotFound("SCIM user principal not found".to_owned()))?;
        let next_display = patch.requested_display_name().or(current_display);
        let next_active = patch.requested_active_state().unwrap_or(current_active);
        if !next_active {
            self.execute_atomic_offboarding(
                tenant_id,
                principal_id,
                "scim_patch_active_false",
                correlation_id,
            )
            .await?;
        }
        let external_id = self
            .repo
            .find_linked_identity_by_principal(tenant_id, principal_id)
            .await?
            .and_then(|l| l.scim_external_id.or(Some(l.immutable_sub)));
        Ok(ScimUserResource {
            schemas: vec![SCIM_CORE_USER_SCHEMA.to_owned()],
            id: Some(principal_id.as_uuid()),
            external_id,
            user_name: email,
            display_name: next_display,
            active: next_active,
        })
    }

    pub async fn delete_user(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        correlation_id: CorrelationId,
    ) -> Result<(), KernelError> {
        if self
            .directory
            .get_principal_profile(tenant_id, principal_id)
            .await?
            .is_none()
        {
            return Err(KernelError::NotFound(
                "SCIM user principal not found".to_owned(),
            ));
        }
        self.execute_atomic_offboarding(tenant_id, principal_id, "scim_delete_user", correlation_id)
            .await
    }

    pub async fn upsert_group(
        &self,
        tenant_id: TenantId,
        idp_id: Option<Uuid>,
        group: ScimGroupResource,
    ) -> Result<ScimGroupResource, KernelError> {
        scim_upsert_group(&*self.repo, tenant_id, idp_id, group).await
    }

    pub async fn list_groups(
        &self,
        tenant_id: TenantId,
        page: u32,
        limit: u32,
    ) -> Result<ScimListResponse<ScimGroupResource>, KernelError> {
        scim_list_groups(&*self.repo, tenant_id, page, limit).await
    }

    pub async fn delete_group(
        &self,
        tenant_id: TenantId,
        group_id: Uuid,
    ) -> Result<(), KernelError> {
        if !self.repo.delete_scim_group(tenant_id, group_id).await? {
            return Err(KernelError::NotFound("SCIM group not found".to_owned()));
        }
        Ok(())
    }

    async fn execute_atomic_offboarding(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        reason: &str,
        correlation_id: CorrelationId,
    ) -> Result<(), KernelError> {
        let now = Utc::now();
        let deactivated = self
            .repo
            .deactivate_linked_identities_for_principal(tenant_id, principal_id, now)
            .await?;
        let summary = self
            .directory
            .offboard_principal_atomically(tenant_id, principal_id, reason, correlation_id)
            .await?;
        let event = CloudEventV1::new(
            tenant_id,
            "iam.principal.offboarded.v1",
            "urn:sovereign-iam:bc-federation-scim",
            Some(format!("principal:{}", principal_id.as_uuid())),
            serde_json::json!({
                "tenant_id": tenant_id.as_uuid(),
                "principal_id": principal_id.as_uuid(),
                "reason": reason,
                "deactivated_links": deactivated,
                "revoked_artifacts": summary.revoked_artifacts,
                "removed_tuples": summary.removed_tuples,
                "offboarded_at": now.to_rfc3339(),
            }),
            correlation_id,
        );
        let key = format!(
            "offboard:{}:{}:{}",
            tenant_id.as_uuid(),
            principal_id.as_uuid(),
            now.timestamp_nanos_opt().unwrap_or_default()
        );
        let _ = self.outbox.enqueue(event, key).await?;
        Ok(())
    }
}
