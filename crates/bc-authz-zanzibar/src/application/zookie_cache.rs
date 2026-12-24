use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;

use kernel_types::{TenantId, Zookie};
use sha2::{Digest, Sha256};

use crate::domain::models::{CaveatEvalContext, ObjectRef, SubjectRef};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    tenant_id: TenantId,
    subject: String,
    relation: String,
    object: String,
    context_fingerprint: [u8; 16],
}

#[derive(Debug, Clone, Copy)]
struct CachedDecision {
    zookie: Zookie,
    allowed: bool,
}

/// Bounded LRU decision cache indexed by `Zookie` eliminating the Zanzibar *New Enemy Problem* (`AD-08`).
pub struct ZookieDecisionCache {
    capacity: usize,
    inner: RwLock<(HashMap<CacheKey, CachedDecision>, VecDeque<CacheKey>)>,
}

impl Default for ZookieDecisionCache {
    fn default() -> Self {
        Self::new(8_192)
    }
}

impl ZookieDecisionCache {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            capacity: cap,
            inner: RwLock::new((HashMap::with_capacity(cap.min(1024)), VecDeque::new())),
        }
    }

    /// Looks up a cached verdict only if `cached.zookie >= min_required_zookie`.
    /// Stale entries (`cached.zookie < min_required_zookie`) are immediately evicted.
    #[must_use]
    pub fn get_fresh(
        &self,
        tenant_id: TenantId,
        subject: &SubjectRef,
        relation: &str,
        object: &ObjectRef,
        ctx: &CaveatEvalContext,
        min_required_zookie: Zookie,
    ) -> Option<(Zookie, bool)> {
        let key = build_key(tenant_id, subject, relation, object, ctx);
        let mut guard = self.inner.write().ok()?;
        let entry = guard.0.get(&key).copied()?;
        if entry.zookie.is_at_least_as_fresh(min_required_zookie) {
            Some((entry.zookie, entry.allowed))
        } else {
            guard.0.remove(&key);
            None
        }
    }

    /// Inserts an evaluated decision stamped with `evaluated_zookie`.
    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &self,
        tenant_id: TenantId,
        subject: &SubjectRef,
        relation: &str,
        object: &ObjectRef,
        ctx: &CaveatEvalContext,
        evaluated_zookie: Zookie,
        allowed: bool,
    ) {
        let key = build_key(tenant_id, subject, relation, object, ctx);
        let Ok(mut guard) = self.inner.write() else {
            return;
        };
        if let Some(existing) = guard.0.get(&key)
            && existing.zookie > evaluated_zookie
        {
            return;
        }
        if !guard.0.contains_key(&key) {
            while guard.0.len() >= self.capacity {
                if let Some(oldest) = guard.1.pop_front() {
                    guard.0.remove(&oldest);
                } else {
                    break;
                }
            }
            guard.1.push_back(key.clone());
        }
        guard.0.insert(
            key,
            CachedDecision {
                zookie: evaluated_zookie,
                allowed,
            },
        );
    }

    /// Evicts all entries for `tenant_id` older than `new_zookie`.
    pub fn invalidate_stale_tenant(&self, tenant_id: TenantId, new_zookie: Zookie) {
        let Ok(mut guard) = self.inner.write() else {
            return;
        };
        guard
            .0
            .retain(|k, v| k.tenant_id != tenant_id || v.zookie.is_at_least_as_fresh(new_zookie));
    }
}

fn build_key(
    tenant_id: TenantId,
    subject: &SubjectRef,
    relation: &str,
    object: &ObjectRef,
    ctx: &CaveatEvalContext,
) -> CacheKey {
    let mut hasher = Sha256::new();
    if let Some(ref ip) = ctx.client_ip {
        hasher.update(ip.as_bytes());
    }
    hasher.update(b"|");
    for a in &ctx.amr {
        hasher.update(a.as_bytes());
        hasher.update(b",");
    }
    if let Some(t) = ctx.request_time {
        hasher.update(t.timestamp().to_le_bytes());
    }
    for (k, v) in &ctx.attributes {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
    }
    for (k, v) in &ctx.numeric_attributes {
        hasher.update(k.as_bytes());
        hasher.update(v.to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut fp = [0u8; 16];
    fp.copy_from_slice(&digest[..16]);
    CacheKey {
        tenant_id,
        subject: subject.format_canonical(),
        relation: relation.to_owned(),
        object: object.format_canonical(),
        context_fingerprint: fp,
    }
}
