use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use kernel_pqc::fill_os_random;
use kernel_types::KernelError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

pub const DEFAULT_ARGON2_MAX_CONCURRENCY: usize = 8;
pub const DEFAULT_ARGON2_QUEUE_TIMEOUT_MS: u64 = 250;

/// Semaphore-protected Argon2id Bulkhead (`AD-03` — caps concurrent hashes to `<= 8`, `<= 250 ms` wait).
pub struct Argon2Bulkhead {
    semaphore: Arc<Semaphore>,
    queue_timeout: Duration,
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
    dummy_phc_hash: Arc<String>,
    rejected_total: AtomicU64,
}

impl Argon2Bulkhead {
    /// Creates an Argon2id bulkhead with production `64 MiB` (`65_536 KiB`) or custom test memory cost.
    pub fn new(
        max_concurrent: usize,
        queue_timeout_ms: u64,
        memory_kib: u32,
        time_cost: u32,
    ) -> Result<Self, KernelError> {
        let clamped_slots = max_concurrent.clamp(1, 32);
        let mem = memory_kib.clamp(19_456, 65_536);
        let iters = time_cost.clamp(1, 5);
        let dummy =
            hash_password_sync("sovereign-iam-dummy-anti-enumeration-secret", mem, iters, 1)?;

        Ok(Self {
            semaphore: Arc::new(Semaphore::new(clamped_slots)),
            queue_timeout: Duration::from_millis(queue_timeout_ms.clamp(1, 2000)),
            memory_kib: mem,
            time_cost: iters,
            parallelism: 1,
            dummy_phc_hash: Arc::new(dummy),
            rejected_total: AtomicU64::new(0),
        })
    }

    pub fn production_default() -> Result<Self, KernelError> {
        Self::new(
            DEFAULT_ARGON2_MAX_CONCURRENCY,
            DEFAULT_ARGON2_QUEUE_TIMEOUT_MS,
            65_536,
            3,
        )
    }

    pub fn fast_test_default(
        max_concurrent: usize,
        queue_timeout_ms: u64,
    ) -> Result<Self, KernelError> {
        Self::new(max_concurrent, queue_timeout_ms, 19_456, 2)
    }

    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    #[must_use]
    pub fn rejected_count(&self) -> u64 {
        self.rejected_total.load(Ordering::Relaxed)
    }

    async fn acquire_slot(&self) -> Result<OwnedSemaphorePermit, KernelError> {
        let sem = Arc::clone(&self.semaphore);
        match tokio::time::timeout(self.queue_timeout, sem.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(KernelError::Internal("argon2 semaphore closed".to_owned())),
            Err(_) => {
                self.rejected_total.fetch_add(1, Ordering::Relaxed);
                Err(KernelError::RateLimited(
                    "Argon2id bulkhead queue wait exceeded 250 ms; Retry-After: 2".to_owned(),
                ))
            }
        }
    }

    pub async fn hash_password(&self, raw_password: &str) -> Result<String, KernelError> {
        self.hash_password_min_len(raw_password, 8).await
    }

    pub async fn hash_password_min_len(
        &self,
        raw_password: &str,
        min_len: usize,
    ) -> Result<String, KernelError> {
        let floor = min_len.clamp(8, 128);
        if !(floor..=128).contains(&raw_password.len()) {
            return Err(KernelError::validation_field(
                "password",
                format!("must be between {floor} and 128 characters"),
            ));
        }
        let permit = self.acquire_slot().await?;
        let pw = Zeroizing::new(raw_password.to_owned());
        let mem = self.memory_kib;
        let t = self.time_cost;
        let p = self.parallelism;

        tokio::task::spawn_blocking(move || {
            let _held = permit;
            hash_password_sync(&pw, mem, t, p)
        })
        .await
        .map_err(|e| KernelError::Internal(format!("argon2 blocking join error: {e}")))?
    }

    pub async fn verify_password(
        &self,
        raw_password: &str,
        phc_hash: &str,
    ) -> Result<bool, KernelError> {
        let permit = self.acquire_slot().await?;
        let pw = Zeroizing::new(raw_password.to_owned());
        let hash = phc_hash.to_owned();

        tokio::task::spawn_blocking(move || {
            let _held = permit;
            let Ok(parsed) = PasswordHash::new(&hash) else {
                return false;
            };
            Argon2::default()
                .verify_password(pw.as_bytes(), &parsed)
                .is_ok()
        })
        .await
        .map_err(|e| KernelError::Internal(format!("argon2 verify join error: {e}")))
    }

    /// Executes full Argon2id work against the precomputed dummy PHC hash to prevent email enumeration (`AC-2`).
    pub async fn verify_dummy_password(&self, candidate_password: &str) -> Result<(), KernelError> {
        let dummy = Arc::clone(&self.dummy_phc_hash);
        let _ = self.verify_password(candidate_password, &dummy).await?;
        Ok(())
    }
}

fn hash_password_sync(
    raw_password: &str,
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
) -> Result<String, KernelError> {
    let mut salt_bytes = [0u8; 16];
    fill_os_random(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| KernelError::Internal(format!("argon2 salt encode: {e}")))?;
    let params = Params::new(memory_kib, time_cost, parallelism, None)
        .map_err(|e| KernelError::Internal(format!("argon2 params: {e}")))?;
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let phc = hasher
        .hash_password(raw_password.as_bytes(), &salt)
        .map_err(|e| KernelError::Internal(format!("argon2 hash: {e}")))?;
    Ok(phc.to_string())
}
