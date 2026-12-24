use kernel_types::KernelError;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

const LEAF_DOMAIN_PREFIX: u8 = 0x00;
const NODE_DOMAIN_PREFIX: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleStep {
    pub sibling_hex: String,
    pub sibling_is_left: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    pub leaf_event_sha3_256: String,
    pub steps: Vec<MerkleStep>,
    pub root_sha3_256: String,
}

fn decode_hash32(hex_str: &str) -> Result<[u8; 32], KernelError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| KernelError::validation(format!("invalid sha3-256 hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| KernelError::validation("sha3-256 digest must be 32 bytes"))
}

fn hash_leaf(event_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update([LEAF_DOMAIN_PREFIX]);
    h.update(event_hash);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update([NODE_DOMAIN_PREFIX]);
    h.update(left);
    h.update(right);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Computes RFC 6962 domain-separated binary Merkle Tree `SHA3-256` root over hex event hashes (`AD-10`).
pub fn compute_merkle_root_sha3_256(event_hashes_hex: &[String]) -> Result<String, KernelError> {
    if event_hashes_hex.is_empty() {
        return Err(KernelError::validation(
            "cannot compute Merkle root over empty audit batch",
        ));
    }

    let mut level: Vec<[u8; 32]> = event_hashes_hex
        .iter()
        .map(|h| decode_hash32(h).map(|raw| hash_leaf(&raw)))
        .collect::<Result<Vec<_>, _>>()?;

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0;
        while idx < level.len() {
            if idx + 1 < level.len() {
                next.push(hash_internal(&level[idx], &level[idx + 1]));
            } else {
                next.push(level[idx]);
            }
            idx += 2;
        }
        level = next;
    }

    Ok(hex::encode(level[0]))
}

pub fn generate_merkle_inclusion_proof(
    event_hashes_hex: &[String],
    target_index: usize,
) -> Result<MerkleInclusionProof, KernelError> {
    if event_hashes_hex.is_empty() || target_index >= event_hashes_hex.len() {
        return Err(KernelError::validation(
            "invalid target_index for Merkle proof",
        ));
    }

    let mut level: Vec<[u8; 32]> = event_hashes_hex
        .iter()
        .map(|h| decode_hash32(h).map(|raw| hash_leaf(&raw)))
        .collect::<Result<Vec<_>, _>>()?;

    let mut pos = target_index;
    let mut steps = Vec::new();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0;
        while idx < level.len() {
            if idx + 1 < level.len() {
                if pos == idx {
                    steps.push(MerkleStep {
                        sibling_hex: hex::encode(level[idx + 1]),
                        sibling_is_left: false,
                    });
                } else if pos == idx + 1 {
                    steps.push(MerkleStep {
                        sibling_hex: hex::encode(level[idx]),
                        sibling_is_left: true,
                    });
                }
                next.push(hash_internal(&level[idx], &level[idx + 1]));
            } else {
                next.push(level[idx]);
            }
            idx += 2;
        }
        pos /= 2;
        level = next;
    }

    Ok(MerkleInclusionProof {
        leaf_event_sha3_256: event_hashes_hex[target_index].clone(),
        steps,
        root_sha3_256: hex::encode(level[0]),
    })
}

pub fn verify_merkle_inclusion_proof(proof: &MerkleInclusionProof) -> Result<bool, KernelError> {
    let raw_leaf = decode_hash32(&proof.leaf_event_sha3_256)?;
    let mut current = hash_leaf(&raw_leaf);

    for step in &proof.steps {
        let sibling = decode_hash32(&step.sibling_hex)?;
        current = if step.sibling_is_left {
            hash_internal(&sibling, &current)
        } else {
            hash_internal(&current, &sibling)
        };
    }

    Ok(hex::encode(current) == proof.root_sha3_256)
}
