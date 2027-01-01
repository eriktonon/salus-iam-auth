use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use kernel_pqc::{ENVELOPE_VERSION_V2, PqcSealedEnvelope, canonical_envelope_aad, fill_os_random};
use kernel_types::{TenantId, VaultRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::application::envelope_vault::PqcEnvelopeVault;
use crate::domain::error::VaultError;
use crate::domain::port::SecretStorePort;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundledSealedFile {
    envelope: PqcSealedEnvelope,
    aad_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SealedDiskFormat {
    PureEnvelopeWithSidecar,
    BundledJson,
}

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

    /// Computes the hidden `0600` public-AAD context sidecar path enabling offline `rewrap_all_files`.
    #[must_use]
    pub fn aad_sidecar_path(secret_file: &Path) -> Option<PathBuf> {
        let name = secret_file.file_name()?.to_str()?;
        Some(secret_file.with_file_name(format!(".{name}.aad")))
    }

    /// Dry-run verification of all `.json` / `.seal` files in `self.root_dir` without mutating disk.
    pub fn verify_rewrap_all_files_dry_run(
        &self,
        target_vault: &PqcEnvelopeVault,
    ) -> Result<usize, VaultError> {
        self.rewrap_all_files_internal(target_vault, true)
    }

    /// Atomically re-wraps all `.json` / `.seal` files in `self.root_dir` to `target_vault`
    /// with `0600` temp-file write + `fsync` + full on-disk unseal verification BEFORE `rename`.
    pub fn rewrap_all_files(&self, target_vault: &PqcEnvelopeVault) -> Result<usize, VaultError> {
        self.rewrap_all_files_internal(target_vault, false)
    }

    fn rewrap_all_files_internal(
        &self,
        target_vault: &PqcEnvelopeVault,
        dry_run: bool,
    ) -> Result<usize, VaultError> {
        verify_dir_mode_0700(&self.root_dir)?;
        let entries = collect_sealed_file_paths(&self.root_dir)?;
        let mut count = 0usize;

        for file_path in entries {
            let file_name = file_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| VaultError::InvalidInput("non-UTF-8 vault filename".to_owned()))?;
            let raw = fs::read(&file_path).map_err(|e| {
                VaultError::Backend(format!("failed reading sealed file '{file_name}': {e}"))
            })?;
            let (envelope, aad_bytes, fmt) = parse_disk_envelope_and_aad(&file_path, &raw)?;
            let original_pt = self.envelope_vault.unseal(&envelope, &aad_bytes)?;
            let rewrapped =
                self.envelope_vault
                    .rewrap_envelope(target_vault, &envelope, &aad_bytes)?;
            if rewrapped.version != ENVELOPE_VERSION_V2 {
                return Err(VaultError::Backend(
                    "rewrapped local envelope must be V2 MAL-BIND".to_owned(),
                ));
            }

            if !dry_run {
                let encoded = encode_disk_envelope(&rewrapped, &aad_bytes, fmt)?;
                atomic_verified_rewrap_write_0600(
                    &self.root_dir,
                    file_name,
                    &file_path,
                    &encoded,
                    target_vault,
                    &aad_bytes,
                    original_pt.as_slice(),
                )?;
            }
            count = count.saturating_add(1);
        }

        Ok(count)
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
        let envelope: PqcSealedEnvelope = match serde_json::from_slice(&raw) {
            Ok(env) => env,
            Err(_) => serde_json::from_slice::<BundledSealedFile>(&raw)
                .map(|b| b.envelope)
                .map_err(|e| {
                    VaultError::Backend(format!(
                        "corrupt local sealed envelope for '{secret_ref}': {e}"
                    ))
                })?,
        };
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
        if let Some(sidecar) = Self::aad_sidecar_path(&final_path) {
            atomic_write_0600(&self.root_dir, &format!("{digest_hex}.aad"), &sidecar, aad)?;
        }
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

fn collect_sealed_file_paths(root_dir: &Path) -> Result<Vec<PathBuf>, VaultError> {
    let rd = fs::read_dir(root_dir)
        .map_err(|e| VaultError::Backend(format!("read local vault dir failed: {e}")))?;
    let mut paths = Vec::new();
    for item in rd {
        let entry =
            item.map_err(|e| VaultError::Backend(format!("local vault dir entry error: {e}")))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let is_target_ext = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("seal")
            });
        if !is_target_ext {
            continue;
        }
        let sym_meta = fs::symlink_metadata(&path).map_err(|e| {
            VaultError::Backend(format!("metadata failed for sealed file '{name}': {e}"))
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(VaultError::InvalidInput(format!(
                "refusing symlink inside local vault directory: '{name}'"
            )));
        }
        if sym_meta.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn parse_disk_envelope_and_aad(
    file_path: &Path,
    raw: &[u8],
) -> Result<(PqcSealedEnvelope, Vec<u8>, SealedDiskFormat), VaultError> {
    let file_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    if let Ok(bundled) = serde_json::from_slice::<BundledSealedFile>(raw) {
        let aad = hex::decode(bundled.aad_hex.trim()).map_err(|e| {
            VaultError::InvalidInput(format!("invalid aad_hex in '{file_name}': {e}"))
        })?;
        return Ok((bundled.envelope, aad, SealedDiskFormat::BundledJson));
    }

    let envelope: PqcSealedEnvelope = serde_json::from_slice(raw).map_err(|e| {
        VaultError::Backend(format!("corrupt local sealed file '{file_name}': {e}"))
    })?;
    let sidecar_candidates = [
        LocalSealedVaultAdapter::aad_sidecar_path(file_path),
        Some(file_path.with_file_name(format!("{file_name}.aad"))),
    ];
    for candidate in sidecar_candidates.into_iter().flatten() {
        if let Ok(aad) = fs::read(&candidate)
            && !aad.is_empty()
        {
            return Ok((envelope, aad, SealedDiskFormat::PureEnvelopeWithSidecar));
        }
    }
    Err(VaultError::InvalidInput(format!(
        "missing AAD sidecar metadata for sealed file '{file_name}'"
    )))
}

fn encode_disk_envelope(
    envelope: &PqcSealedEnvelope,
    aad: &[u8],
    fmt: SealedDiskFormat,
) -> Result<Vec<u8>, VaultError> {
    match fmt {
        SealedDiskFormat::PureEnvelopeWithSidecar => serde_json::to_vec(envelope)
            .map_err(|e| VaultError::Backend(format!("envelope json serialize: {e}"))),
        SealedDiskFormat::BundledJson => serde_json::to_vec(&BundledSealedFile {
            envelope: envelope.clone(),
            aad_hex: hex::encode(aad),
        })
        .map_err(|e| VaultError::Backend(format!("bundled envelope json serialize: {e}"))),
    }
}

fn atomic_verified_rewrap_write_0600(
    root_dir: &Path,
    stem: &str,
    final_path: &Path,
    payload: &[u8],
    target_vault: &PqcEnvelopeVault,
    aad: &[u8],
    expected_plaintext: &[u8],
) -> Result<(), VaultError> {
    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd);
    let tmp_path = root_dir.join(format!(".{stem}.{}.tmp", hex::encode(rnd)));

    let stage_res = (|| -> io::Result<Vec<u8>> {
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
        fs::read(&tmp_path)
    })();

    let disk_bytes = match stage_res {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(VaultError::Backend(format!(
                "atomic 0600 temp vault write failed: {e}"
            )));
        }
    };

    let verify_res = (|| -> Result<(), VaultError> {
        let parsed_env = match serde_json::from_slice::<PqcSealedEnvelope>(&disk_bytes) {
            Ok(env) => env,
            Err(_) => serde_json::from_slice::<BundledSealedFile>(&disk_bytes)
                .map(|b| b.envelope)
                .map_err(|e| {
                    VaultError::Backend(format!("staged temp envelope parse failed: {e}"))
                })?,
        };
        let reopened = target_vault.unseal(&parsed_env, aad)?;
        if reopened.len() != expected_plaintext.len()
            || !bool::from(reopened.as_slice().ct_eq(expected_plaintext))
        {
            return Err(VaultError::Backend(
                "staged temp envelope plaintext mismatch before atomic rename".to_owned(),
            ));
        }
        Ok(())
    })();

    if let Err(err) = verify_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Backend(format!(
            "atomic vault rename failed: {e}"
        )));
    }
    if let Ok(dir_handle) = File::open(root_dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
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
