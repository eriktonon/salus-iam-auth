use std::fs;
use std::path::Path;
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use iam_pqc_sdk::{
    TokenVerificationOptions, verify_dpop_proof, verify_eddsa_oidc_jwt, verify_pqc_access_token,
};
use kernel_pqc::{
    HybridSigner, PqcJwksDocument, SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073, StandardJwksDocument,
    XWingKeyPair, rfc10073_verify, verify_mldsa65_raw, verify_nist_kats,
};
use serde_json::{Value, json};

use crate::CliError;

/// `salus verify token` — Offline verification of 3-part `EdDSA`/`Ed25519`, 3-part RFC 10073/9964 `AKP`, or 4-part `SovereignHybridPQC` tokens.
pub fn run_verify_token(
    token: &str,
    jwks_file: &Path,
    issuer: &str,
    audience: &str,
) -> Result<(), CliError> {
    let raw_jwks = fs::read_to_string(jwks_file)?;
    let segments: Vec<&str> = token.split('.').collect();
    if !matches!(segments.len(), 3 | 4) {
        return Err(CliError::Verify(
            "token must have 3 (JWS) or 4 (SovereignHybridPQC) segments".into(),
        ));
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(segments[0])
        .map_err(|e| CliError::Verify(format!("JOSE header b64u decode: {e}")))?;
    let hdr_val: Value = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| CliError::Verify(format!("JOSE header JSON: {e}")))?;
    let alg = hdr_val["alg"].as_str().unwrap_or_default();

    let sdk_opts = TokenVerificationOptions::new(issuer, audience, Utc::now());
    let is_pqc_jws =
        segments.len() == 4 || matches!(alg, SUITE_SIG_RFC10073 | SUITE_SIG_MLDSA65_AKP);

    let claims = if is_pqc_jws {
        let mut pqc_jwks: PqcJwksDocument = serde_json::from_str(&raw_jwks)
            .map_err(|e| CliError::Verify(format!("invalid PQC JWKS document: {e}")))?;
        if pqc_jwks.akp_keys.is_empty() && !pqc_jwks.keys.is_empty() {
            pqc_jwks = PqcJwksDocument::from_composite_jwks(pqc_jwks.keys);
        }
        verify_pqc_access_token(token, &pqc_jwks, &sdk_opts)
            .map_err(|e| CliError::Verify(e.to_string()))?
    } else {
        let std_jwks: StandardJwksDocument = serde_json::from_str(&raw_jwks)
            .map_err(|e| CliError::Verify(format!("invalid Standard JWKS document: {e}")))?;
        verify_eddsa_oidc_jwt(token, &std_jwks, &sdk_opts)
            .map_err(|e| CliError::Verify(e.to_string()))?
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "verified": true,
            "alg": alg,
            "iss": claims.iss,
            "sub": claims.sub,
            "aud": claims.aud,
            "tenant_id": claims.tenant_id,
            "scope": claims.scope,
            "cnf": claims.cnf,
            "jti": claims.jti,
            "exp": claims.exp,
        }))?
    );
    Ok(())
}

/// `salus verify dpop` — Offline verification of an RFC 9449 classical or PQC `AKP` DPoP proof.
pub fn run_verify_dpop(
    proof: &str,
    method: &str,
    url: &str,
    access_token: Option<&str>,
    jkt: Option<&str>,
    max_skew_secs: i64,
) -> Result<(), CliError> {
    let verified = verify_dpop_proof(
        proof,
        method,
        url,
        access_token,
        jkt,
        Utc::now(),
        max_skew_secs,
    )
    .map_err(|e| CliError::Verify(e.to_string()))?;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "verified": true,
            "jkt": verified.jkt,
            "jti": verified.jti,
            "alg": verified.alg,
            "htm": verified.htm,
            "htu": verified.htu,
            "iat": verified.iat,
            "ath": verified.ath,
        }))?
    );
    Ok(())
}

fn percentile_us(samples: &mut [u64], pct: usize) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    let idx = ((samples.len() - 1) * pct) / 100;
    samples[idx]
}

fn elapsed_us(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// `salus kat-bench` — Executes deterministic NIST ACVP KATs and benchmarks `X-Wing`, `ML-DSA-65`, and `RFC 10073`.
pub fn run_kat_bench(raw_iterations: usize) -> Result<(), CliError> {
    let iterations = raw_iterations.clamp(1, 10_000);

    let kat_t0 = Instant::now();
    let kat_report = verify_nist_kats().map_err(|e| CliError::Crypto(e.to_string()))?;
    let kat_duration_us = elapsed_us(kat_t0);

    let xwing_kp = XWingKeyPair::from_seed("bench-xwing-01", &[0x42_u8; 32]);
    let xwing_pk = xwing_kp.public_key_bytes();
    let signer = HybridSigner::from_master_seed("bench-sig-01", &[0x5A_u8; 64])
        .map_err(|e| CliError::Crypto(e.to_string()))?;
    let vk = signer.verifying_key();
    let comp_pk = signer.composite_public_key_bytes();
    let bench_msg = b"salus-iam-auth-2027-pqc-reference-benchmark-transcript-v1";

    let mut xwing_enc_us = Vec::with_capacity(iterations);
    let mut xwing_dec_us = Vec::with_capacity(iterations);
    let mut mldsa_sign_us = Vec::with_capacity(iterations);
    let mut mldsa_ver_us = Vec::with_capacity(iterations);
    let mut rfc10073_sign_us = Vec::with_capacity(iterations);
    let mut rfc10073_ver_us = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let t0 = Instant::now();
        let (_ss_enc, ct) =
            XWingKeyPair::encapsulate(&xwing_pk).map_err(|e| CliError::Crypto(e.to_string()))?;
        xwing_enc_us.push(elapsed_us(t0));

        let t1 = Instant::now();
        let _ss_dec = xwing_kp
            .decapsulate(&ct)
            .map_err(|e| CliError::Crypto(e.to_string()))?;
        xwing_dec_us.push(elapsed_us(t1));

        let t2 = Instant::now();
        let mldsa_sig = signer
            .sign_mldsa65_akp(bench_msg)
            .map_err(|e| CliError::Crypto(e.to_string()))?;
        mldsa_sign_us.push(elapsed_us(t2));

        let t3 = Instant::now();
        verify_mldsa65_raw(&vk.mldsa65_pub, bench_msg, b"", &mldsa_sig)
            .map_err(|e| CliError::Crypto(e.to_string()))?;
        mldsa_ver_us.push(elapsed_us(t3));

        let t4 = Instant::now();
        let comp_sig = signer
            .sign_rfc10073_composite(bench_msg, b"")
            .map_err(|e| CliError::Crypto(e.to_string()))?;
        rfc10073_sign_us.push(elapsed_us(t4));

        let t5 = Instant::now();
        rfc10073_verify(&comp_pk, bench_msg, b"", &comp_sig)
            .map_err(|e| CliError::Crypto(e.to_string()))?;
        rfc10073_ver_us.push(elapsed_us(t5));
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "kat_verified": kat_report.verified,
            "kat_duration_us": kat_duration_us,
            "iterations": iterations,
            "benchmarks_microseconds": {
                "xwing_encapsulate": {
                    "p50_us": percentile_us(&mut xwing_enc_us, 50),
                    "p95_us": percentile_us(&mut xwing_enc_us, 95),
                },
                "xwing_decapsulate": {
                    "p50_us": percentile_us(&mut xwing_dec_us, 50),
                    "p95_us": percentile_us(&mut xwing_dec_us, 95),
                },
                "ml_dsa_65_sign": {
                    "p50_us": percentile_us(&mut mldsa_sign_us, 50),
                    "p95_us": percentile_us(&mut mldsa_sign_us, 95),
                },
                "ml_dsa_65_verify": {
                    "p50_us": percentile_us(&mut mldsa_ver_us, 50),
                    "p95_us": percentile_us(&mut mldsa_ver_us, 95),
                },
                "rfc10073_mldsa65_ed25519_sha512_sign": {
                    "p50_us": percentile_us(&mut rfc10073_sign_us, 50),
                    "p95_us": percentile_us(&mut rfc10073_sign_us, 95),
                },
                "rfc10073_mldsa65_ed25519_sha512_verify": {
                    "p50_us": percentile_us(&mut rfc10073_ver_us, 50),
                    "p95_us": percentile_us(&mut rfc10073_ver_us, 95),
                },
            }
        }))?
    );
    Ok(())
}
