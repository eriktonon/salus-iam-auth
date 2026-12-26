use kernel_pqc::MLDSA65_PUBKEY_LEN;
use kernel_types::KernelError;

use crate::application::passkey_ceremony::{COSE_ALG_EDDSA, COSE_ALG_MLDSA65};

const COSE_OKP_ED25519_PREFIX: [u8; 10] =
    [0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
/// Canonical COSE_Key CBOR map `{1: 7 (AKP), 3: -49 (ML-DSA-65), -1: bstr(1952)}` (`F-16`).
const COSE_AKP_MLDSA65_PREFIX: [u8; 10] =
    [0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0];

/// Decoded WebAuthn COSE public key supporting classical `Ed25519` (`alg = -8`) and PQC `ML-DSA-65` (`alg = -49`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedPasskeyPublicKey {
    Ed25519([u8; 32]),
    MlDsa65(Vec<u8>),
}

#[must_use]
pub fn encode_cose_okp_ed25519_pubkey(ed25519_pub: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(42);
    out.extend_from_slice(&COSE_OKP_ED25519_PREFIX);
    out.extend_from_slice(ed25519_pub);
    out
}

/// Encodes a `1952`-byte NIST FIPS 204 `ML-DSA-65` public key as COSE `AKP` (`kty = 7`, `alg = -49`).
pub fn encode_cose_akp_mldsa65_pubkey(mldsa65_pub: &[u8]) -> Result<Vec<u8>, KernelError> {
    if mldsa65_pub.len() != MLDSA65_PUBKEY_LEN {
        return Err(KernelError::validation(format!(
            "ML-DSA-65 Passkey public key must be {MLDSA65_PUBKEY_LEN} B"
        )));
    }
    let mut out = Vec::with_capacity(COSE_AKP_MLDSA65_PREFIX.len() + MLDSA65_PUBKEY_LEN);
    out.extend_from_slice(&COSE_AKP_MLDSA65_PREFIX);
    out.extend_from_slice(mldsa65_pub);
    Ok(out)
}

pub fn decode_cose_okp_ed25519_pubkey(cose: &[u8]) -> Result<[u8; 32], KernelError> {
    match decode_cose_passkey_pubkey(cose)? {
        DecodedPasskeyPublicKey::Ed25519(pk) => Ok(pk),
        DecodedPasskeyPublicKey::MlDsa65(_) => Err(KernelError::Unauthorized(
            "expected COSE OKP Ed25519 key, found AKP ML-DSA-65".to_owned(),
        )),
    }
}

/// Decodes COSE_Key CBOR maps for `alg = -8` (`OKP` `Ed25519`) and `alg = -49` (`AKP` `ML-DSA-65`, `1952 B`).
pub fn decode_cose_passkey_pubkey(cose: &[u8]) -> Result<DecodedPasskeyPublicKey, KernelError> {
    if cose.len() == 42 && cose.starts_with(&COSE_OKP_ED25519_PREFIX) {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&cose[10..42]);
        return Ok(DecodedPasskeyPublicKey::Ed25519(pk));
    }
    if cose.len() == 10 + MLDSA65_PUBKEY_LEN && cose.starts_with(&COSE_AKP_MLDSA65_PREFIX) {
        return Ok(DecodedPasskeyPublicKey::MlDsa65(cose[10..].to_vec()));
    }
    if cose.len() == 32 {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(cose);
        return Ok(DecodedPasskeyPublicKey::Ed25519(pk));
    }
    if let Some(parsed) = parse_generic_cbor_cose_key(cose) {
        return Ok(parsed);
    }
    Err(KernelError::Unauthorized(
        "unsupported WebAuthn COSE public key format (expected alg=-49 ML-DSA-65 or alg=-8 Ed25519)"
            .to_owned(),
    ))
}

fn parse_generic_cbor_cose_key(buf: &[u8]) -> Option<DecodedPasskeyPublicKey> {
    let first = *buf.first()?;
    if (first >> 5) != 5 {
        return None;
    }
    let map_len = usize::from(first & 0x1f);
    if !(3..=8).contains(&map_len) {
        return None;
    }
    let mut pos = 1_usize;
    let (mut kty, mut alg, mut crv) = (None, None, None);
    let (mut neg1_bytes, mut neg2_bytes) = (None, None);

    for _ in 0..map_len {
        let key = read_cbor_int(buf, &mut pos)?;
        if ((*buf.get(pos)?) >> 5) == 2 {
            let bytes = read_cbor_bstr(buf, &mut pos)?;
            match key {
                -1 => neg1_bytes = Some(bytes),
                -2 => neg2_bytes = Some(bytes),
                _ => {}
            }
        } else {
            let int_val = read_cbor_int(buf, &mut pos)?;
            match key {
                1 => kty = Some(int_val),
                3 => alg = Some(int_val),
                -1 => crv = Some(int_val),
                _ => {}
            }
        }
    }
    if pos != buf.len() {
        return None;
    }
    match (kty?, alg?) {
        (1, COSE_ALG_EDDSA) if crv == Some(6) => {
            let arr: [u8; 32] = neg2_bytes?.try_into().ok()?;
            Some(DecodedPasskeyPublicKey::Ed25519(arr))
        }
        (7, COSE_ALG_MLDSA65) => {
            let pk = neg1_bytes?;
            (pk.len() == MLDSA65_PUBKEY_LEN).then(|| DecodedPasskeyPublicKey::MlDsa65(pk.to_vec()))
        }
        _ => None,
    }
}

fn read_cbor_int(buf: &[u8], pos: &mut usize) -> Option<i32> {
    let hdr = *buf.get(*pos)?;
    *pos += 1;
    let raw: i32 = match hdr & 0x1f {
        info @ 0..=23 => i32::from(info),
        24 => {
            let b = *buf.get(*pos)?;
            *pos += 1;
            i32::from(b)
        }
        25 => {
            let (hi, lo) = (*buf.get(*pos)?, *buf.get(*pos + 1)?);
            *pos += 2;
            i32::from(u16::from_be_bytes([hi, lo]))
        }
        _ => return None,
    };
    match hdr >> 5 {
        0 => Some(raw),
        1 => Some(-1 - raw),
        _ => None,
    }
}

fn read_cbor_bstr<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let hdr = *buf.get(*pos)?;
    if (hdr >> 5) != 2 {
        return None;
    }
    *pos += 1;
    let len: usize = match hdr & 0x1f {
        info @ 0..=23 => usize::from(info),
        24 => {
            let b = *buf.get(*pos)?;
            *pos += 1;
            usize::from(b)
        }
        25 => {
            let (hi, lo) = (*buf.get(*pos)?, *buf.get(*pos + 1)?);
            *pos += 2;
            usize::from(u16::from_be_bytes([hi, lo]))
        }
        _ => return None,
    };
    let end = pos.checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    Some(slice)
}
