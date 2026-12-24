use chrono::{DateTime, Utc};
use kernel_types::TenantId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const SCIM_CORE_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const SCIM_CORE_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const SCIM_LIST_RESPONSE_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const SCIM_PATCH_OP_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/// Persisted SCIM 2.0 bearer token record (`federation.scim_tokens`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimTokenRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub idp_id: Option<Uuid>,
    pub name: String,
    pub token_sha256: String,
    pub scopes: Vec<String>,
    pub status: String,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// One-time raw SCIM bearer token returned upon token provisioning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedScimBearerToken {
    pub record: ScimTokenRecord,
    pub raw_bearer_token: String,
}

/// RFC 7643 SCIM 2.0 User resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimUserResource {
    pub schemas: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    #[serde(rename = "externalId", skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "displayName", skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub active: bool,
}

/// Member reference inside a SCIM 2.0 Group resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimGroupMemberDto {
    pub value: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

/// RFC 7643 SCIM 2.0 Group resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimGroupResource {
    pub schemas: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    #[serde(rename = "externalId", skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(default)]
    pub members: Vec<ScimGroupMemberDto>,
    #[serde(default = "default_true")]
    pub active: bool,
}

const fn default_true() -> bool {
    true
}

/// Single operation inside an RFC 7644 SCIM 2.0 `PatchOp` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimPatchOp {
    pub op: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub value: serde_json::Value,
}

/// RFC 7644 SCIM 2.0 `PatchOp` request envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimPatchRequest {
    pub schemas: Vec<String>,
    #[serde(rename = "Operations")]
    pub operations: Vec<ScimPatchOp>,
}

impl ScimPatchRequest {
    /// Extracts requested `active` boolean if any operation mutates `active` (direct path or Entra value map).
    #[must_use]
    pub fn requested_active_state(&self) -> Option<bool> {
        let mut state = None;
        for op in &self.operations {
            let op_lower = op.op.to_ascii_lowercase();
            if op_lower != "replace" && op_lower != "add" {
                continue;
            }
            if op
                .path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("active"))
            {
                if let Some(b) = op.value.as_bool() {
                    state = Some(b);
                } else if let Some(s) = op.value.as_str() {
                    if s.eq_ignore_ascii_case("false") {
                        state = Some(false);
                    } else if s.eq_ignore_ascii_case("true") {
                        state = Some(true);
                    }
                }
            } else if op.path.is_none()
                && let Some(b) = op.value.get("active").and_then(serde_json::Value::as_bool)
            {
                state = Some(b);
            }
        }
        state
    }

    /// Extracts optional `displayName` update from a SCIM patch payload.
    #[must_use]
    pub fn requested_display_name(&self) -> Option<String> {
        for op in &self.operations {
            if op
                .path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("displayName"))
                && let Some(s) = op.value.as_str()
            {
                return Some(s.to_owned());
            }
            if op.path.is_none()
                && let Some(s) = op
                    .value
                    .get("displayName")
                    .and_then(serde_json::Value::as_str)
            {
                return Some(s.to_owned());
            }
        }
        None
    }
}

/// RFC 7644 SCIM 2.0 `ListResponse` envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimListResponse<T> {
    pub schemas: Vec<String>,
    #[serde(rename = "totalResults")]
    pub total_results: u64,
    #[serde(rename = "startIndex")]
    pub start_index: u32,
    #[serde(rename = "itemsPerPage")]
    pub items_per_page: u32,
    #[serde(rename = "Resources")]
    pub resources: Vec<T>,
}
