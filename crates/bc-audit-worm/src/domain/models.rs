use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use kernel_types::{CorrelationId, KernelError, PrincipalId, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventCategory {
    Authn,
    Oauth2Token,
    BotDefense,
    FederationScim,
    AuthzTuple,
    AuthzSchema,
    KeyRotation,
    TenantAdmin,
}

impl AuditEventCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authn => "authn",
            Self::Oauth2Token => "oauth2_token",
            Self::BotDefense => "bot_defense",
            Self::FederationScim => "federation_scim",
            Self::AuthzTuple => "authz_tuple",
            Self::AuthzSchema => "authz_schema",
            Self::KeyRotation => "key_rotation",
            Self::TenantAdmin => "tenant_admin",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        match raw {
            "authn" => Ok(Self::Authn),
            "oauth2_token" => Ok(Self::Oauth2Token),
            "bot_defense" => Ok(Self::BotDefense),
            "federation_scim" => Ok(Self::FederationScim),
            "authz_tuple" => Ok(Self::AuthzTuple),
            "authz_schema" => Ok(Self::AuthzSchema),
            "key_rotation" => Ok(Self::KeyRotation),
            "tenant_admin" => Ok(Self::TenantAdmin),
            _ => Err(KernelError::validation_field(
                "event_category",
                "invalid audit event category",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allow,
    Deny,
    Error,
    Alert,
}

impl AuditOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Error => "error",
            Self::Alert => "alert",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        match raw {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "error" => Ok(Self::Error),
            "alert" => Ok(Self::Alert),
            _ => Err(KernelError::validation_field(
                "outcome",
                "invalid audit outcome",
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    pub tenant_id: TenantId,
    pub event_category: AuditEventCategory,
    pub event_action: String,
    pub outcome: AuditOutcome,
    pub actor_principal_id: Option<PrincipalId>,
    pub actor_client_id: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub client_ip: Option<String>,
    pub transport_pqc_suite: Option<String>,
    pub correlation_id: CorrelationId,
    pub traceparent: Option<String>,
    pub event_payload: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainedAuditRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub chain_seq: i64,
    pub event_category: AuditEventCategory,
    pub event_action: String,
    pub outcome: AuditOutcome,
    pub actor_principal_id: Option<PrincipalId>,
    pub actor_client_id: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub client_ip: Option<String>,
    pub transport_pqc_suite: Option<String>,
    pub correlation_id: CorrelationId,
    pub traceparent: Option<String>,
    pub event_payload: serde_json::Value,
    pub prev_event_hash: String,
    pub event_sha3_256: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewSlhDsaWormAnchor {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub first_seq: i64,
    pub last_seq: i64,
    pub event_count: i32,
    pub first_event_sha3_256: String,
    pub last_event_sha3_256: String,
    pub prev_anchor_merkle_root: String,
    pub merkle_root_sha3_256: String,
    pub hybrid_sig_key_id: String,
    pub hybrid_sig_suite: String,
    pub ed25519_sig: Vec<u8>,
    pub mldsa65_sig: Vec<u8>,
    pub slh_dsa_key_id: String,
    pub slh_dsa_pub_b64u: String,
    pub slh_dsa_suite: String,
    pub slh_dsa_shake_128f_sig: Vec<u8>,
    pub external_worm_object_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormAnchorRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub first_seq: i64,
    pub last_seq: i64,
    pub event_count: i32,
    pub first_event_sha3_256: String,
    pub last_event_sha3_256: String,
    pub prev_anchor_merkle_root: String,
    pub merkle_root_sha3_256: String,
    pub hybrid_sig_key_id: String,
    pub hybrid_sig_suite: String,
    pub ed25519_sig: Vec<u8>,
    pub mldsa65_sig: Vec<u8>,
    pub slh_dsa_key_id: String,
    pub slh_dsa_pub_b64u: String,
    pub slh_dsa_suite: String,
    pub slh_dsa_shake_128f_sig: Vec<u8>,
    pub external_worm_object_uri: Option<String>,
    pub anchored_at: DateTime<Utc>,
}

impl WormAnchorRecord {
    #[must_use]
    pub fn to_summary(&self) -> WormAnchorSummary {
        WormAnchorSummary {
            anchor_id: self.id,
            tenant_id: self.tenant_id,
            first_seq: self.first_seq,
            last_seq: self.last_seq,
            event_count: self.event_count,
            first_event_sha3_256: self.first_event_sha3_256.clone(),
            last_event_sha3_256: self.last_event_sha3_256.clone(),
            prev_anchor_merkle_root: self.prev_anchor_merkle_root.clone(),
            merkle_root_sha3_256: self.merkle_root_sha3_256.clone(),
            hybrid_sig_key_id: self.hybrid_sig_key_id.clone(),
            ed25519_sig_b64u: URL_SAFE_NO_PAD.encode(&self.ed25519_sig),
            mldsa65_sig_b64u: URL_SAFE_NO_PAD.encode(&self.mldsa65_sig),
            slh_dsa_key_id: self.slh_dsa_key_id.clone(),
            slh_dsa_pub_b64u: self.slh_dsa_pub_b64u.clone(),
            slh_dsa_suite: self.slh_dsa_suite.clone(),
            slh_dsa_sig_b64u: URL_SAFE_NO_PAD.encode(&self.slh_dsa_shake_128f_sig),
            anchored_at: self.anchored_at,
        }
    }
}

/// OpenAPI v1 summary & offline verification proof DTO (`openapi-v1.yaml#/components/schemas/WormAnchorSummary`, `F-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WormAnchorSummary {
    pub anchor_id: Uuid,
    pub tenant_id: TenantId,
    pub first_seq: i64,
    pub last_seq: i64,
    pub event_count: i32,
    pub first_event_sha3_256: String,
    pub last_event_sha3_256: String,
    pub prev_anchor_merkle_root: String,
    pub merkle_root_sha3_256: String,
    pub hybrid_sig_key_id: String,
    pub ed25519_sig_b64u: String,
    pub mldsa65_sig_b64u: String,
    pub slh_dsa_key_id: String,
    #[serde(default)]
    pub slh_dsa_pub_b64u: String,
    pub slh_dsa_suite: String,
    pub slh_dsa_sig_b64u: String,
    pub anchored_at: DateTime<Utc>,
}
