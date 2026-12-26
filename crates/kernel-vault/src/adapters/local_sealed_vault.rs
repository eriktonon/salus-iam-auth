use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use kernel_pqc::{ENVELOPE_VERSION_V2, PqcSealedEnvelope, canonical_envelope_aad, fill_os_random};
use kernel_types::{TenantId, VaultRef};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::application::envelope_vault::PqcEnvelopeVault;
use crate::domain::error::VaultError;
use crate::domain::port::SecretStorePort;

/// Hardened local filesystem secret store persisting `PqcSealedEnvelope` (`V2` `MAL-BIND` + Tenant AAD)
/// inside a `0700` directory with SHA-256 filenames and atomic `0600` temp-write + `sync_all` + `rename`.
pub struct LocalSealedVaultAdapter {
    root_dir: PathBuf,
    envelope_vault: Arc<PqcEnvelopeVault>,
}

impl LocalSealedVaultAdapter {
    pub fn new(
        root_dir: impl Into<PathBuf>,
        envelope_vault: Arc<PqcEnvelopeVault>,
    ) -> Result<Self, VaultError> {
        let dir = root_dir.into();
        fs::create_dir_all(&dir)
            .map_err(|e| VaultError::Backend(format!("create local vault dir failed: {e}")))?;
        enforce_dir_mode_0700(&dir)?;
        let canonical_dir = fs::canonicalize(&dir)
            .map_err(|e| VaultError::Backend(format!("canonicalize local vault dir: {e}")))?;
        Ok(Self {
            root_dir: canonical_dir,
            envelope_vault,
        })
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Computes a traversal-immune SHA-256 hex filename inside `self.root_dir`.
    #[must_use]
    pub fn secret_file_path(&self, secret_ref: &VaultRef) -> PathBuf {
        let digest_hex = hex::encode(Sha256::digest(secret_ref.as_str().as_bytes()));
        self.root_dir.join(format!("{digest_hex}.pqc.json"))
    }
}

#[async_trait]
impl SecretStorePort for LocalSealedVaultAdapter {
    async fn get_secret(
        &self,
        secret_ref: &VaultRef,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let path = self.secret_file_path(secret_ref);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(VaultError::NotFound(secret_ref.to_string()));
            }
            Err(e) => {
                return Err(VaultError::Backend(format!(
                    "local vault read error for '{secret_ref}': {e}"
                )));
            }
        };
        let envelope: PqcSealedEnvelope = serde_json::from_slice(&raw).map_err(|e| {
            VaultError::Backend(format!(
                "corrupt local sealed envelope for '{secret_ref}': {e}"
            ))
        })?;
        self.envelope_vault.unseal(&envelope, aad)
    }

    async fn put_secret(
        &self,
        secret_ref: &VaultRef,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(), VaultError> {
        enforce_dir_mode_0700(&self.root_dir)?;
        let envelope = self.envelope_vault.seal(plaintext, aad)?;
        if envelope.version != ENVELOPE_VERSION_V2 {
            return Err(VaultError::Backend(
                "expected V2 MAL-BIND envelope from PqcEnvelopeVault".to_owned(),
            ));
        }
        let encoded = serde_json::to_vec(&envelope)
            .map_err(|e| VaultError::Backend(format!("envelope json serialize: {e}")))?;

        let final_path = self.secret_file_path(secret_ref);
        let digest_hex = hex::encode(Sha256::digest(secret_ref.as_str().as_bytes()));
        atomic_write_0600(&self.root_dir, &digest_hex, &final_path, &encoded)
    }

    async fn health_check(&self) -> Result<(), VaultError> {
        verify_dir_mode_0700(&self.root_dir)?;
        let canary_aad = canonical_envelope_aad(TenantId::new(), "vault_health_canary", "canary");
        let mut canary_pt = Zeroizing::new([0u8; 32]);
        fill_os_random(canary_pt.as_mut());

        let env = self.envelope_vault.seal(canary_pt.as_ref(), &canary_aad)?;
        if env.version != ENVELOPE_VERSION_V2 {
            return Err(VaultError::Backend(
                "local vault canary did not emit V2 MAL-BIND envelope".to_owned(),
            ));
        }
        let encoded = serde_json::to_vec(&env)
            .map_err(|e| VaultError::Backend(format!("canary serialize: {e}")))?;

        let mut suffix = [0u8; 8];
        fill_os_random(&mut suffix);
        let canary_name = format!(".health-canary-{}", hex::encode(suffix));
        let canary_path = self.root_dir.join(format!("{canary_name}.json"));

        atomic_write_0600(&self.root_dir, &canary_name, &canary_path, &encoded)?;
        let read_res = fs::read(&canary_path);
        let _ = fs::remove_file(&canary_path);

        let disk_bytes =
            read_res.map_err(|e| VaultError::Backend(format!("canary read failed: {e}")))?;
        let parsed: PqcSealedEnvelope = serde_json::from_slice(&disk_bytes)
            .map_err(|e| VaultError::Backend(format!("canary parse failed: {e}")))?;
        let unsealed = self.envelope_vault.unseal(&parsed, &canary_aad)?;
        if !bool::from(unsealed.as_slice().ct_eq(canary_pt.as_ref())) {
            return Err(VaultError::Backend(
                "local vault live seal/unseal canary plaintext mismatch".to_owned(),
            ));
        }
        Ok(())
    }
}

fn atomic_write_0600(
    root_dir: &Path,
    stem: &str,
    final_path: &Path,
    payload: &[u8],
) -> Result<(), VaultError> {
    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd);
    let tmp_path = root_dir.join(format!(".{stem}.{}.tmp", hex::encode(rnd)));

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(payload)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, final_path)?;
        if let Ok(dir_handle) = File::open(root_dir) {
            let _ = dir_handle.sync_all();
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Backend(format!(
            "atomic 0600 vault write failed: {e}"
        )));
    }
    Ok(())
}

fn enforce_dir_mode_0700(dir: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| VaultError::Backend(format!("chmod 0700 failed on vault dir: {e}")))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn verify_dir_mode_0700(dir: &Path) -> Result<(), VaultError> {
    let meta = fs::metadata(dir)
        .map_err(|e| VaultError::Backend(format!("local vault dir metadata failed: {e}")))?;
    if !meta.is_dir() {
        return Err(VaultError::Backend(
            "local vault root path is not a directory".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(VaultError::Backend(format!(
                "local vault directory permissions must be 0700, found {mode:04o}"
            )));
        }
    }
    Ok(())
}
