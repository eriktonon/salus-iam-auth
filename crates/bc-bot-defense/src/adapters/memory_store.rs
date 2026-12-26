use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId};

use crate::domain::models::{EnrolledDeviceKey, TenantRiskPolicy};
use crate::domain::ports::{
    ConsumeNonceRecord, DeviceKeyRegistryPort, NonceReplayStorePort, RiskPolicyRepositoryPort,
};

/// Default hard ceiling on active unexpired nonces in `InMemoryNonceReplayStore` (`F-17`).
pub const DEFAULT_REPLAY_STORE_CAPACITY: usize = 131_072;

/// In-memory `O(1)` atomic single-use JTI & nonce replay ledger with hard memory ceiling (`F-17`).
pub struct InMemoryNonceReplayStore {
    consumed: RwLock<HashMap<(TenantId, String), DateTime<Utc>>>,
    max_capacity: usize,
}

impl Default for InMemoryNonceReplayStore {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_REPLAY_STORE_CAPACITY)
    }
}

impl InMemoryNonceReplayStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(max_capacity: usize) -> Self {
        Self {
            consumed: RwLock::new(HashMap::new()),
            max_capacity: max_capacity.max(1),
        }
    }
}

#[async_trait]
impl NonceReplayStorePort for InMemoryNonceReplayStore {
    async fn try_consume_once(&self, rec: ConsumeNonceRecord<'_>) -> Result<bool, KernelError> {
        let mut guard = self
            .consumed
            .write()
            .map_err(|_| KernelError::Internal("replay lock poisoned".to_owned()))?;
        guard.retain(|_, exp| *exp > rec.now);
        let key = (rec.tenant_id, rec.nonce_jti_sha256.to_owned());
        if guard.contains_key(&key) {
            return Ok(false);
        }
        if guard.len() >= self.max_capacity {
            return Ok(false);
        }
        guard.insert(key, rec.expires_at);
        Ok(true)
    }
}

#[derive(Default)]
pub struct InMemoryDeviceKeyRegistry {
    keys: RwLock<Vec<EnrolledDeviceKey>>,
}

impl InMemoryDeviceKeyRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enroll(&self, key: EnrolledDeviceKey) -> Result<(), KernelError> {
        let mut guard = self
            .keys
            .write()
            .map_err(|_| KernelError::Internal("device registry lock poisoned".to_owned()))?;
        guard.push(key);
        Ok(())
    }
}

#[async_trait]
impl DeviceKeyRegistryPort for InMemoryDeviceKeyRegistry {
    async fn find_active_by_thumbprint(
        &self,
        tenant_id: TenantId,
        thumbprint_sha256: &str,
    ) -> Result<Option<EnrolledDeviceKey>, KernelError> {
        let guard = self
            .keys
            .read()
            .map_err(|_| KernelError::Internal("device registry lock poisoned".to_owned()))?;
        Ok(guard
            .iter()
            .find(|k| {
                k.active && k.tenant_id == tenant_id && k.thumbprint_sha256 == thumbprint_sha256
            })
            .cloned())
    }

    async fn find_active_by_key_id(
        &self,
        tenant_id: TenantId,
        key_id: &str,
    ) -> Result<Option<EnrolledDeviceKey>, KernelError> {
        let guard = self
            .keys
            .read()
            .map_err(|_| KernelError::Internal("device registry lock poisoned".to_owned()))?;
        Ok(guard
            .iter()
            .find(|k| k.active && k.tenant_id == tenant_id && k.key_id == key_id)
            .cloned())
    }
}

#[derive(Default)]
pub struct InMemoryRiskPolicyStore {
    policies: RwLock<HashMap<TenantId, TenantRiskPolicy>>,
}

impl InMemoryRiskPolicyStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&self, policy: TenantRiskPolicy) -> Result<(), KernelError> {
        let mut guard = self
            .policies
            .write()
            .map_err(|_| KernelError::Internal("policy lock poisoned".to_owned()))?;
        guard.insert(policy.tenant_id, policy);
        Ok(())
    }
}

#[async_trait]
impl RiskPolicyRepositoryPort for InMemoryRiskPolicyStore {
    async fn get_policy_or_default(
        &self,
        tenant_id: TenantId,
    ) -> Result<TenantRiskPolicy, KernelError> {
        let guard = self
            .policies
            .read()
            .map_err(|_| KernelError::Internal("policy lock poisoned".to_owned()))?;
        Ok(guard
            .get(&tenant_id)
            .cloned()
            .unwrap_or_else(|| TenantRiskPolicy::sovereign_default(tenant_id)))
    }
}
