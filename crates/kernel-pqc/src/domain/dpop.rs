use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::{self, Deserializer};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::application::rfc10073::RFC10073_COMPOSITE_PK_LEN;
use crate::application::signer::{HybridSigner, MLDSA65_PUBKEY_LEN};
use crate::domain::error::PqcError;
use crate::domain::suites::{ALG_ED25519_RFC9864, SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073};

/// RFC 9449 DPoP public JWK (`OKP` Ed25519 or RFC 9964 `AKP` `ML-DSA-65` / `MLDSA65-Ed25519-SHA512`).
/// Strictly rejects any JWK containing private key fields (`d`, `priv`, `seed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DpopJwk {
    Okp { crv: String, x: String },
    Akp { alg: String, pub_b64u: String },
}

impl DpopJwk {
    pub fn validate(&self) -> Result<(), PqcError> {
        match self {
            Self::Okp { crv, x } => {
                if crv != "Ed25519" {
                    return Err(PqcError::InvalidInput(format!(
                        "DPoP OKP crv must be Ed25519, got {crv}"
                    )));
                }
                let decoded = URL_SAFE_NO_PAD
                    .decode(x)
                    .map_err(|e| PqcError::InvalidInput(format!("invalid DPoP OKP x b64u: {e}")))?;
                if decoded.len() != 32 {
                    return Err(PqcError::InvalidInput(
                        "DPoP OKP Ed25519 public key must be 32 B".to_owned(),
                    ));
                }
                Ok(())
            }
            Self::Akp { alg, pub_b64u } => {
                let expected_len = match alg.as_str() {
                    SUITE_SIG_MLDSA65_AKP => MLDSA65_PUBKEY_LEN,
                    SUITE_SIG_RFC10073 => RFC10073_COMPOSITE_PK_LEN,
                    _ => {
                        return Err(PqcError::InvalidInput(format!(
                            "unsupported DPoP AKP alg: {alg}"
                        )));
                    }
                };
                let decoded = URL_SAFE_NO_PAD.decode(pub_b64u).map_err(|e| {
                    PqcError::InvalidInput(format!("invalid DPoP AKP pub b64u: {e}"))
                })?;
                if decoded.len() != expected_len {
                    return Err(PqcError::InvalidInput(format!(
                        "DPoP AKP {alg} public key must be {expected_len} B, got {}",
                        decoded.len()
                    )));
                }
                Ok(())
            }
        }
    }
}

impl Serialize for DpopJwk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Okp { crv, x } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("kty", "OKP")?;
                map.serialize_entry("crv", crv)?;
                map.serialize_entry("x", x)?;
                map.end()
            }
            Self::Akp { alg, pub_b64u } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("kty", "AKP")?;
                map.serialize_entry("alg", alg)?;
                map.serialize_entry("pub", pub_b64u)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for DpopJwk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = Map::<String, Value>::deserialize(deserializer)?;
        for forbidden in ["d", "priv", "seed", "private_key", "sk"] {
            if map.contains_key(forbidden) {
                return Err(de::Error::custom(format!(
                    "DPoP JWK MUST NOT contain private key field '{forbidden}'"
                )));
            }
        }
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "kty" | "crv" | "x" | "alg" | "pub" | "use" | "kid"
            ) {
                return Err(de::Error::custom(format!(
                    "unsupported or forbidden DPoP JWK field '{key}'"
                )));
            }
        }

        let kty = map
            .get("kty")
            .and_then(Value::as_str)
            .ok_or_else(|| de::Error::missing_field("kty"))?;

        let jwk = match kty {
            "OKP" => {
                let crv = map
                    .get("crv")
                    .and_then(Value::as_str)
                    .ok_or_else(|| de::Error::missing_field("crv"))?
                    .to_owned();
                let x = map
                    .get("x")
                    .and_then(Value::as_str)
                    .ok_or_else(|| de::Error::missing_field("x"))?
                    .to_owned();
                Self::Okp { crv, x }
            }
            "AKP" => {
                let alg = map
                    .get("alg")
                    .and_then(Value::as_str)
                    .ok_or_else(|| de::Error::missing_field("alg"))?
                    .to_owned();
                let pub_b64u = map
                    .get("pub")
                    .and_then(Value::as_str)
                    .ok_or_else(|| de::Error::missing_field("pub"))?
                    .to_owned();
                Self::Akp { alg, pub_b64u }
            }
            other => {
                return Err(de::Error::custom(format!(
                    "unsupported DPoP JWK kty '{other}'"
                )));
            }
        };
        jwk.validate().map_err(de::Error::custom)?;
        Ok(jwk)
    }
}

/// RFC 9449 DPoP proof JOSE header (`typ == "dpop+jwt"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpopProofHeader {
    pub typ: String,
    pub alg: String,
    pub jwk: DpopJwk,
}

/// RFC 9449 DPoP proof payload claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopProofClaims {
    pub jti: String,
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ath: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// Computes canonical RFC 7638 (`OKP`) / RFC 9964 §6 (`AKP`) SHA-256 JWK Thumbprint (`jkt`).
#[must_use]
pub fn compute_jwk_thumbprint_s256(jwk: &DpopJwk) -> String {
    let canonical_json = match jwk {
        DpopJwk::Akp { alg, pub_b64u } => {
            format!("{{\"alg\":\"{alg}\",\"kty\":\"AKP\",\"pub\":\"{pub_b64u}\"}}")
        }
        DpopJwk::Okp { crv: _, x } => {
            format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}")
        }
    };
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_json.as_bytes()))
}

/// Computes RFC 9449 §4.2 `ath` (`base64url(SHA-256(access_token_ascii))`).
#[must_use]
pub fn compute_access_token_hash_s256(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// Builds the matching `DpopJwk` public key entry from a `HybridSigner` for the requested DPoP `alg`.
pub fn dpop_jwk_for_signer(signer: &HybridSigner, alg: &str) -> Result<DpopJwk, PqcError> {
    let vk = signer.verifying_key();
    match alg {
        "EdDSA" | ALG_ED25519_RFC9864 => Ok(DpopJwk::Okp {
            crv: "Ed25519".to_owned(),
            x: URL_SAFE_NO_PAD.encode(vk.ed25519_pub),
        }),
        SUITE_SIG_MLDSA65_AKP => Ok(DpopJwk::Akp {
            alg: SUITE_SIG_MLDSA65_AKP.to_owned(),
            pub_b64u: URL_SAFE_NO_PAD.encode(&vk.mldsa65_pub),
        }),
        SUITE_SIG_RFC10073 => Ok(DpopJwk::Akp {
            alg: SUITE_SIG_RFC10073.to_owned(),
            pub_b64u: URL_SAFE_NO_PAD.encode(signer.composite_public_key_bytes()),
        }),
        _ => Err(PqcError::InvalidInput(format!(
            "unsupported DPoP alg '{alg}'"
        ))),
    }
}

/// Signs an RFC 9449 Post-Quantum or Classical DPoP proof JWT (`typ: "dpop+jwt"`).
pub fn sign_dpop_proof(
    signer: &HybridSigner,
    alg: &str,
    claims: &DpopProofClaims,
) -> Result<String, PqcError> {
    let jwk = dpop_jwk_for_signer(signer, alg)?;
    let header = DpopProofHeader {
        typ: "dpop+jwt".to_owned(),
        alg: alg.to_owned(),
        jwk,
    };
    let hdr_bytes =
        serde_json::to_vec(&header).map_err(|e| PqcError::Signing(format!("dpop hdr: {e}")))?;
    let claims_bytes =
        serde_json::to_vec(claims).map_err(|e| PqcError::Signing(format!("dpop claims: {e}")))?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(hdr_bytes),
        URL_SAFE_NO_PAD.encode(claims_bytes)
    );

    let sig_bytes: Vec<u8> = match alg {
        "EdDSA" | ALG_ED25519_RFC9864 => signer
            .sign_classical_ed25519(signing_input.as_bytes())
            .to_vec(),
        SUITE_SIG_MLDSA65_AKP => signer.sign_mldsa65_akp(signing_input.as_bytes())?,
        SUITE_SIG_RFC10073 => signer.sign_rfc10073_composite(signing_input.as_bytes(), b"")?,
        _ => {
            return Err(PqcError::InvalidInput(format!(
                "unsupported DPoP alg '{alg}'"
            )));
        }
    };
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(sig_bytes)
    ))
}
