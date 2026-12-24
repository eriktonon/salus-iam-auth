use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId, Zookie};
use serde::{Deserialize, Serialize};

fn is_valid_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    (2..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Canonical object reference `<object_type>:<object_id>` (e.g. `folder:eng-specs`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ObjectRef {
    pub object_type: String,
    pub object_id: String,
}

impl ObjectRef {
    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        let Some((ty, id)) = raw.trim().split_once(':') else {
            return Err(KernelError::validation_field(
                "object",
                "must match <type>:<id>",
            ));
        };
        let id_trim = id.trim();
        if !is_valid_ident(ty) || id_trim.is_empty() || id_trim.len() > 255 {
            return Err(KernelError::validation_field(
                "object",
                "invalid object namespace or id",
            ));
        }
        Ok(Self {
            object_type: ty.to_owned(),
            object_id: id_trim.to_owned(),
        })
    }

    #[must_use]
    pub fn format_canonical(&self) -> String {
        format!("{}:{}", self.object_type, self.object_id)
    }
}

/// Canonical subject reference `<type>:<id>` (direct) or `<type>:<id>#<relation>` (userset).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SubjectRef {
    pub subject_type: String,
    pub subject_id: String,
    pub subject_relation: String,
}

impl SubjectRef {
    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        let Some((ty, rest)) = raw.trim().split_once(':') else {
            return Err(KernelError::validation_field(
                "subject",
                "must match <type>:<id> or <type>:<id>#<relation>",
            ));
        };
        let (id_part, rel_part) = match rest.split_once('#') {
            Some((i, r)) => (i.trim(), r.trim()),
            None => (rest.trim(), ""),
        };
        if !is_valid_ident(ty)
            || id_part.is_empty()
            || id_part.len() > 255
            || (!rel_part.is_empty() && !is_valid_ident(rel_part))
        {
            return Err(KernelError::validation_field(
                "subject",
                "invalid subject format",
            ));
        }
        Ok(Self {
            subject_type: ty.to_owned(),
            subject_id: id_part.to_owned(),
            subject_relation: rel_part.to_owned(),
        })
    }

    #[must_use]
    pub fn is_direct(&self) -> bool {
        self.subject_relation.is_empty()
    }

    #[must_use]
    pub fn format_canonical(&self) -> String {
        if self.subject_relation.is_empty() {
            format!("{}:{}", self.subject_type, self.subject_id)
        } else {
            format!(
                "{}:{}#{}",
                self.subject_type, self.subject_id, self.subject_relation
            )
        }
    }
}

/// Optional ABAC caveat attached to a relationship tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaveatBinding {
    pub name: String,
    pub params: serde_json::Value,
}

/// Persisted Zanzibar relationship tuple (`authz.tuples`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationTuple {
    pub object: ObjectRef,
    pub relation: String,
    pub subject: SubjectRef,
    pub caveat: Option<CaveatBinding>,
    pub created_zookie: Zookie,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Tuple write/delete payload item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TupleMutation {
    pub object: ObjectRef,
    pub relation: String,
    pub subject: SubjectRef,
    pub caveat: Option<CaveatBinding>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl TupleMutation {
    pub fn parse_raw(
        object: &str,
        relation: &str,
        subject: &str,
        caveat: Option<CaveatBinding>,
    ) -> Result<Self, KernelError> {
        if !is_valid_ident(relation.trim()) {
            return Err(KernelError::validation_field(
                "relation",
                "invalid relation identifier",
            ));
        }
        if let Some(ref c) = caveat
            && !is_valid_ident(&c.name)
        {
            return Err(KernelError::validation_field(
                "caveat",
                "invalid caveat identifier",
            ));
        }
        Ok(Self {
            object: ObjectRef::parse(object)?,
            relation: relation.trim().to_owned(),
            subject: SubjectRef::parse(subject)?,
            caveat,
            expires_at: None,
        })
    }
}

/// Zanzibar causal consistency requirement (`AD-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConsistencyRequirement {
    #[default]
    MinimizeLatency,
    AtLeastAsFresh(Zookie),
    FullyConsistent,
}

/// Resolution path recorded on every `Check` verdict (`openapi-v1.yaml` & `authz-v1.proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolutionPath {
    RbacFastPath,
    RebacCache,
    RebacGraph,
    DeniedMaxDepth,
    DeniedCaveat,
}

impl ResolutionPath {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RbacFastPath => "rbac_fast_path",
            Self::RebacCache => "rebac_cache",
            Self::RebacGraph => "rebac_graph",
            Self::DeniedMaxDepth => "denied_max_depth",
            Self::DeniedCaveat => "denied_caveat",
        }
    }
}

/// Request-time ABAC context supplied to caveat evaluation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaveatEvalContext {
    pub client_ip: Option<String>,
    pub amr: Vec<String>,
    pub request_time: Option<DateTime<Utc>>,
    pub attributes: BTreeMap<String, String>,
    pub numeric_attributes: BTreeMap<String, i64>,
}

#[derive(Debug, Clone)]
pub struct CheckInput {
    pub tenant_id: TenantId,
    pub subject: SubjectRef,
    pub relation: String,
    pub object: ObjectRef,
    pub consistency: ConsistencyRequirement,
    pub context: CaveatEvalContext,
}

#[derive(Debug, Clone)]
pub struct BatchCheckItemInput {
    pub subject: SubjectRef,
    pub relation: String,
    pub object: ObjectRef,
    pub context: CaveatEvalContext,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckVerdict {
    pub allowed: bool,
    pub evaluated_zookie: Zookie,
    pub resolution_path: ResolutionPath,
    pub visited_hops: u32,
    pub latency_micros: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsersetTreeNode {
    pub node_kind: String,
    pub label: String,
    pub direct_subjects: Vec<String>,
    pub children: Vec<UsersetTreeNode>,
}

#[derive(Debug, Clone)]
pub struct WriteTuplesInput {
    pub tenant_id: TenantId,
    pub writes: Vec<TupleMutation>,
    pub deletes: Vec<TupleMutation>,
    pub actor_principal_id: Option<uuid::Uuid>,
    pub idempotency_key: Option<String>,
    pub correlation_id: kernel_types::CorrelationId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteTuplesOutcome {
    pub zookie: Zookie,
    pub written_count: u32,
    pub deleted_count: u32,
    pub committed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedSchemaRecord {
    pub tenant_id: TenantId,
    pub schema_version: i32,
    pub dsl_source: String,
    pub dsl_sha256: String,
    pub namespaces_count: i32,
    pub published_at: DateTime<Utc>,
}
