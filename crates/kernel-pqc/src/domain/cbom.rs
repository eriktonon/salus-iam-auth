use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::application::kat::KatReport;
use crate::domain::suites::{
    CryptoSuiteRegistry, DALEK_VERSION, OID_MLDSA65_ED25519_SHA512, SUITE_ANCHOR_SLH,
    SUITE_KEM_768, SUITE_KEM_1024, SUITE_KEM_XWING, SUITE_SIG_HYBRID, SUITE_SIG_RFC10073,
    SUITE_TLS_HYBRID, SuiteStatus,
};

/// Dynamic per-tenant key asset registered into the CycloneDX 1.6 CBOM for proactive expiry visibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomKeyAsset {
    pub bom_ref: String,
    pub key_id: String,
    pub algorithm: String,
    pub status: SuiteStatus,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomAlgorithmProperties {
    pub primitive: String,
    #[serde(rename = "parameterSetIdentifier")]
    pub parameter_set_identifier: String,
    #[serde(rename = "nistQuantumSecurityLevel")]
    pub nist_quantum_security_level: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomCertificateOrKeyLifetime {
    pub status: String,
    #[serde(rename = "notBefore", skip_serializing_if = "Option::is_none")]
    pub not_before: Option<DateTime<Utc>>,
    #[serde(rename = "notAfter", skip_serializing_if = "Option::is_none")]
    pub not_after: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomCryptoProperties {
    #[serde(rename = "assetType")]
    pub asset_type: String,
    #[serde(
        rename = "algorithmProperties",
        skip_serializing_if = "Option::is_none"
    )]
    pub algorithm_properties: Option<CbomAlgorithmProperties>,
    #[serde(
        rename = "relatedCryptoMaterialProperties",
        skip_serializing_if = "Option::is_none"
    )]
    pub related_material: Option<CbomCertificateOrKeyLifetime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "cryptoProperties")]
    pub crypto_properties: CbomCryptoProperties,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomMetadata {
    pub timestamp: DateTime<Utc>,
    pub service: String,
    pub pqc_kat_verified: bool,
    pub dalek_version: String,
}

/// CycloneDX 1.6 Cryptographic Bill of Materials (`openapi-v1.yaml#/components/schemas/CbomDocument`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomDocument {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    pub version: u32,
    pub metadata: CbomMetadata,
    pub components: Vec<CbomComponent>,
}

/// Generates a CycloneDX 1.6 CBOM inventorying all active NIST FIPS 203/204/205 & dalek 3.0.0 primitives.
#[must_use]
pub fn generate_cyclonedx_cbom(
    registry: &CryptoSuiteRegistry,
    kat_report: &KatReport,
    key_assets: &[CbomKeyAsset],
) -> CbomDocument {
    generate_cyclonedx_cbom_with_tls(registry, kat_report, key_assets, true)
}

/// Generates a CycloneDX 1.6 CBOM, omitting `SUITE_TLS_HYBRID` when `tls_enabled == false`.
#[must_use]
pub fn generate_cyclonedx_cbom_with_tls(
    registry: &CryptoSuiteRegistry,
    kat_report: &KatReport,
    key_assets: &[CbomKeyAsset],
    tls_enabled: bool,
) -> CbomDocument {
    let mut components = Vec::with_capacity(8 + key_assets.len());
    if tls_enabled {
        components.push(algo_component(
            "crypto-tls-x25519mlkem768",
            SUITE_TLS_HYBRID,
            Some("rustls-0.23.46-aws-lc-rs"),
            "kem",
            "X25519MLKEM768",
            3,
            None,
        ));
    }
    components.extend([
        algo_component(
            "crypto-kem-mlkem768",
            SUITE_KEM_768,
            Some("fips203-0.5.0+x25519-dalek-3.0.0"),
            "kem",
            "ML-KEM-768",
            3,
            Some("2.16.840.1.101.3.4.4.2"),
        ),
        algo_component(
            "crypto-kem-mlkem1024",
            SUITE_KEM_1024,
            Some("fips203-0.5.0+x25519-dalek-3.0.0"),
            "kem",
            "ML-KEM-1024",
            5,
            Some("2.16.840.1.101.3.4.4.3"),
        ),
        algo_component(
            "crypto-kem-xwing",
            SUITE_KEM_XWING,
            Some("fips203-0.5.0+x25519-dalek-3.0.0"),
            "kem",
            "X-Wing-ML-KEM-768-X25519",
            3,
            None,
        ),
        algo_component(
            "crypto-sig-ed25519-mldsa65",
            SUITE_SIG_HYBRID,
            Some("fips204-0.5.2+ed25519-dalek-3.0.0"),
            "signature",
            "ML-DSA-65",
            3,
            Some("2.16.840.1.101.3.4.3.18"),
        ),
        algo_component(
            "crypto-sig-rfc10073-mldsa65-ed25519-sha512",
            SUITE_SIG_RFC10073,
            Some("fips204-0.5.2+ed25519-dalek-3.0.0"),
            "signature",
            "id-MLDSA65-Ed25519-SHA512",
            3,
            Some(OID_MLDSA65_ED25519_SHA512),
        ),
        algo_component(
            "crypto-worm-slh-dsa-shake-128f",
            SUITE_ANCHOR_SLH,
            Some("slh-dsa-0.2.0"),
            "signature",
            "SLH-DSA-SHAKE-128f",
            1,
            Some("2.16.840.1.101.3.4.3.27"),
        ),
        algo_component(
            "crypto-kdf-argon2id",
            "Argon2id-PHC",
            Some("argon2-0.5.3"),
            "kdf",
            "Argon2id-m64MiB-t3-p2",
            0,
            None,
        ),
    ]);

    for key in key_assets {
        components.push(CbomComponent {
            component_type: "cryptographic-asset".to_owned(),
            bom_ref: key.bom_ref.clone(),
            name: key.key_id.clone(),
            version: None,
            crypto_properties: CbomCryptoProperties {
                asset_type: "related-crypto-material".to_owned(),
                algorithm_properties: Some(CbomAlgorithmProperties {
                    primitive: "signature".to_owned(),
                    parameter_set_identifier: key.algorithm.clone(),
                    nist_quantum_security_level: 3,
                }),
                related_material: Some(CbomCertificateOrKeyLifetime {
                    status: key.status.as_str().to_owned(),
                    not_before: Some(key.not_before),
                    not_after: Some(key.expires_at),
                }),
                oid: None,
            },
        });
    }

    let _ = &registry.active_signing_key_id;
    CbomDocument {
        bom_format: "CycloneDX".to_owned(),
        spec_version: "1.6".to_owned(),
        version: 1,
        metadata: CbomMetadata {
            timestamp: Utc::now(),
            service: "sovereign-iam".to_owned(),
            pqc_kat_verified: kat_report.verified,
            dalek_version: DALEK_VERSION.to_owned(),
        },
        components,
    }
}

fn algo_component(
    bom_ref: &str,
    name: &str,
    version: Option<&str>,
    primitive: &str,
    param_set: &str,
    nist_level: u8,
    oid: Option<&str>,
) -> CbomComponent {
    CbomComponent {
        component_type: "cryptographic-asset".to_owned(),
        bom_ref: bom_ref.to_owned(),
        name: name.to_owned(),
        version: version.map(str::to_owned),
        crypto_properties: CbomCryptoProperties {
            asset_type: "algorithm".to_owned(),
            algorithm_properties: Some(CbomAlgorithmProperties {
                primitive: primitive.to_owned(),
                parameter_set_identifier: param_set.to_owned(),
                nist_quantum_security_level: nist_level,
            }),
            related_material: None,
            oid: oid.map(str::to_owned),
        },
    }
}
