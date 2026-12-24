use std::collections::{BTreeSet, HashMap};
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId, Zookie};
use uuid::Uuid;

use crate::domain::models::{
    ObjectRef, PublishedSchemaRecord, RelationTuple, WriteTuplesInput, WriteTuplesOutcome,
};
use crate::domain::ports::AuthzRepository;
use crate::domain::schema_dsl::CompiledSchemaIr;

#[derive(Default)]
struct AuthzMemState {
    global_zookie: u64,
    tenant_zookies: HashMap<TenantId, Zookie>,
    schemas: HashMap<TenantId, (PublishedSchemaRecord, CompiledSchemaIr)>,
    tuples: HashMap<TenantId, Vec<RelationTuple>>,
}

/// Deterministic in-memory `AuthzRepository` with monotonic `Zookie` revision counter (`AD-08`).
#[derive(Default)]
pub struct InMemoryAuthzRepository {
    state: RwLock<AuthzMemState>,
}

impl InMemoryAuthzRepository {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: RwLock::new(AuthzMemState {
                global_zookie: 99,
                ..Default::default()
            }),
        }
    }

    fn with_read<T>(&self, f: impl FnOnce(&AuthzMemState) -> T) -> Result<T, KernelError> {
        let g = self
            .state
            .read()
            .map_err(|_| KernelError::Internal("authz lock poisoned".to_owned()))?;
        Ok(f(&g))
    }

    fn with_write<T>(&self, f: impl FnOnce(&mut AuthzMemState) -> T) -> Result<T, KernelError> {
        let mut g = self
            .state
            .write()
            .map_err(|_| KernelError::Internal("authz lock poisoned".to_owned()))?;
        Ok(f(&mut g))
    }
}

#[async_trait]
impl AuthzRepository for InMemoryAuthzRepository {
    async fn publish_schema(
        &self,
        tenant_id: TenantId,
        dsl_source: String,
        compiled: CompiledSchemaIr,
        _published_by: Option<Uuid>,
    ) -> Result<PublishedSchemaRecord, KernelError> {
        self.with_write(|s| {
            let next_ver = s
                .schemas
                .get(&tenant_id)
                .map_or(1, |(rec, _)| rec.schema_version.saturating_add(1));
            let ns_count = i32::try_from(compiled.namespaces.len()).unwrap_or(1);
            let rec = PublishedSchemaRecord {
                tenant_id,
                schema_version: next_ver,
                dsl_source,
                dsl_sha256: compiled.dsl_sha256.clone(),
                namespaces_count: ns_count,
                published_at: Utc::now(),
            };
            s.schemas.insert(tenant_id, (rec.clone(), compiled));
            rec
        })
    }

    async fn get_active_schema(
        &self,
        tenant_id: TenantId,
    ) -> Result<Option<(PublishedSchemaRecord, CompiledSchemaIr)>, KernelError> {
        self.with_read(|s| s.schemas.get(&tenant_id).cloned())
    }

    async fn current_zookie(&self, tenant_id: TenantId) -> Result<Zookie, KernelError> {
        self.with_read(|s| {
            s.tenant_zookies
                .get(&tenant_id)
                .copied()
                .unwrap_or_else(|| Zookie::from_u64(s.global_zookie.max(1)))
        })
    }

    async fn write_tuples(
        &self,
        input: WriteTuplesInput,
    ) -> Result<WriteTuplesOutcome, KernelError> {
        self.with_write(|s| {
            s.global_zookie = s.global_zookie.saturating_add(1);
            let zookie = Zookie::from_u64(s.global_zookie);
            s.tenant_zookies.insert(input.tenant_id, zookie);
            let bucket = s.tuples.entry(input.tenant_id).or_default();

            let mut deleted_count = 0u32;
            for del in &input.deletes {
                let before = bucket.len();
                bucket.retain(|t| {
                    !(t.object == del.object
                        && t.relation == del.relation
                        && t.subject == del.subject)
                });
                let diff = u32::try_from(before.saturating_sub(bucket.len())).unwrap_or(0);
                deleted_count = deleted_count.saturating_add(diff);
            }

            let mut written_count = 0u32;
            for wr in input.writes {
                bucket.retain(|t| {
                    !(t.object == wr.object && t.relation == wr.relation && t.subject == wr.subject)
                });
                bucket.push(RelationTuple {
                    object: wr.object,
                    relation: wr.relation,
                    subject: wr.subject,
                    caveat: wr.caveat,
                    created_zookie: zookie,
                    expires_at: wr.expires_at,
                });
                written_count = written_count.saturating_add(1);
            }

            WriteTuplesOutcome {
                zookie,
                written_count,
                deleted_count,
                committed_at: Utc::now(),
            }
        })
    }

    async fn find_direct_tuple(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
        subject_type: &str,
        subject_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<RelationTuple>, KernelError> {
        self.with_read(|s| {
            s.tuples.get(&tenant_id).and_then(|list| {
                list.iter()
                    .find(|t| {
                        t.object == *object
                            && t.relation == relation
                            && t.subject.subject_type == subject_type
                            && t.subject.subject_id == subject_id
                            && t.subject.subject_relation.is_empty()
                            && t.expires_at.is_none_or(|exp| exp > now)
                    })
                    .cloned()
            })
        })
    }

    async fn list_tuples_for_object_relation(
        &self,
        tenant_id: TenantId,
        object: &ObjectRef,
        relation: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<RelationTuple>, KernelError> {
        self.with_read(|s| {
            s.tuples
                .get(&tenant_id)
                .map(|list| {
                    list.iter()
                        .filter(|t| {
                            t.object == *object
                                && t.relation == relation
                                && t.expires_at.is_none_or(|exp| exp > now)
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        })
    }

    async fn list_candidate_object_ids(
        &self,
        tenant_id: TenantId,
        object_type: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, KernelError> {
        self.with_read(|s| {
            let mut set = BTreeSet::new();
            if let Some(list) = s.tuples.get(&tenant_id) {
                for t in list {
                    if t.expires_at.is_none_or(|exp| exp > now) {
                        if t.object.object_type == object_type {
                            set.insert(t.object.object_id.clone());
                        }
                        if t.subject.subject_type == object_type {
                            set.insert(t.subject.subject_id.clone());
                        }
                    }
                }
            }
            set.into_iter().collect()
        })
    }

    async fn list_candidate_subject_ids(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, KernelError> {
        self.with_read(|s| {
            let mut set = BTreeSet::new();
            if let Some(list) = s.tuples.get(&tenant_id) {
                for t in list {
                    if t.subject.subject_type == subject_type
                        && t.subject.is_direct()
                        && t.expires_at.is_none_or(|exp| exp > now)
                    {
                        set.insert(t.subject.subject_id.clone());
                    }
                }
            }
            set.into_iter().collect()
        })
    }

    async fn delete_all_tuples_for_subject(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        subject_id: &str,
    ) -> Result<u64, KernelError> {
        self.with_write(|s| {
            let Some(bucket) = s.tuples.get_mut(&tenant_id) else {
                return 0;
            };
            let before = bucket.len();
            bucket.retain(|t| {
                !(t.subject.subject_type == subject_type && t.subject.subject_id == subject_id)
            });
            let removed = u64::try_from(before.saturating_sub(bucket.len())).unwrap_or(0);
            if removed > 0 {
                s.global_zookie = s.global_zookie.saturating_add(1);
                s.tenant_zookies
                    .insert(tenant_id, Zookie::from_u64(s.global_zookie));
            }
            removed
        })
    }

    async fn list_tuples_for_subject(
        &self,
        tenant_id: TenantId,
        subject_type: &str,
        subject_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<RelationTuple>, KernelError> {
        self.with_read(|s| {
            s.tuples
                .get(&tenant_id)
                .map(|list| {
                    list.iter()
                        .filter(|t| {
                            t.subject.subject_type == subject_type
                                && t.subject.subject_id == subject_id
                                && t.subject.is_direct()
                                && t.expires_at.is_none_or(|exp| exp > now)
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        })
    }
}
