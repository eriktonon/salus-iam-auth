use chrono::Utc;
use iam_pqc_sdk::canonicalize_dpop_htu;
use kernel_pqc::{
    DpopProofClaims, HybridSigner, compute_access_token_hash_s256, compute_jwk_thumbprint_s256,
    dpop_jwk_for_signer, parse_pqc_master_seed_hex, sign_dpop_proof,
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::cli_args::{DpopProofOpts, TokenExchangeOpts};
use crate::{CliError, build_http_client};

/// RFC 9700 / AD-11 hard HTTP header budget (`Authorization` + `DPoP` < 8192 bytes).
pub const MAX_DPOP_COMBINED_HEADER_BYTES: usize = 8_192;

pub fn build_dpop_signer(seed_hex: Option<&str>) -> Result<HybridSigner, CliError> {
    match seed_hex {
        Some(raw) => {
            let expanded =
                parse_pqc_master_seed_hex(raw).map_err(|e| CliError::Crypto(e.to_string()))?;
            HybridSigner::from_master_seed("salus-cli-dpop", expanded.as_slice())
                .map_err(|e| CliError::Crypto(e.to_string()))
        }
        None => {
            HybridSigner::generate("salus-cli-dpop").map_err(|e| CliError::Crypto(e.to_string()))
        }
    }
}

pub fn mint_dpop_proof_jws(
    signer: &HybridSigner,
    alg: &str,
    method: &str,
    raw_url: &str,
    access_token: Option<&str>,
    nonce: Option<String>,
) -> Result<(String, String, String, String), CliError> {
    let canon_htu =
        canonicalize_dpop_htu(raw_url).map_err(|e| CliError::Usage(format!("invalid htu: {e}")))?;
    let jwk =
        dpop_jwk_for_signer(signer, alg).map_err(|e| CliError::Crypto(format!("dpop jwk: {e}")))?;
    let jkt = compute_jwk_thumbprint_s256(&jwk);
    let jti = Uuid::now_v7().to_string();
    let claims = DpopProofClaims {
        jti: jti.clone(),
        htm: method.to_ascii_uppercase(),
        htu: canon_htu.clone(),
        iat: Utc::now().timestamp(),
        ath: access_token.map(compute_access_token_hash_s256),
        nonce,
    };
    let proof =
        sign_dpop_proof(signer, alg, &claims).map_err(|e| CliError::Crypto(e.to_string()))?;
    Ok((proof, jkt, canon_htu, jti))
}

/// `salus dpop proof` — Signs an RFC 9449 classical (`Ed25519`) or PQC (`ML-DSA-65` / `MLDSA65-Ed25519-SHA512`) DPoP proof.
pub fn run_dpop_proof(opts: DpopProofOpts) -> Result<(), CliError> {
    let signer = build_dpop_signer(opts.seed_hex.as_deref())?;
    let (proof, jkt, canon_htu, jti) = mint_dpop_proof_jws(
        &signer,
        &opts.alg,
        &opts.method,
        &opts.url,
        opts.access_token.as_deref(),
        opts.nonce,
    )?;
    println!(
        "{}",
        json!({
            "dpop": proof,
            "jkt": jkt,
            "alg": opts.alg,
            "htm": opts.method,
            "htu": canon_htu,
            "jti": jti,
        })
    );
    Ok(())
}

/// `salus token exchange` — Acquires a composite PQC or DPoP-bound access token from `{issuer}/oauth2/token`.
pub async fn run_token_exchange(opts: TokenExchangeOpts) -> Result<(), CliError> {
    let token_url = format!("{}/oauth2/token", opts.issuer.trim_end_matches('/'));
    let client = build_http_client(opts.ca_cert.as_deref(), 15)?;

    let body = if let Some(ref subj) = opts.subject_token {
        json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": opts.client_id,
            "client_secret": opts.client_secret,
            "subject_token": subj,
            "requested_token_type": "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt",
            "audience": opts.audience.as_deref().unwrap_or("lastro-api"),
            "scope": opts.scope,
        })
    } else {
        json!({
            "grant_type": "client_credentials",
            "client_id": opts.client_id,
            "client_secret": opts.client_secret,
            "audience": opts.audience,
            "scope": opts.scope,
        })
    };

    if !opts.dpop {
        let resp = client
            .post(&token_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| CliError::Http(format!("token request failed: {e}")))?;
        let status = resp.status();
        let payload: Value = resp
            .json()
            .await
            .map_err(|e| CliError::Http(format!("token response parse: {e}")))?;
        if status != StatusCode::OK {
            return Err(CliError::Http(format!(
                "POST {token_url} returned {status}: {payload}"
            )));
        }
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let signer = build_dpop_signer(opts.seed_hex.as_deref())?;
    let (proof1, jkt, _, _) =
        mint_dpop_proof_jws(&signer, &opts.dpop_alg, "POST", &token_url, None, None)?;
    let first_resp = client
        .post(&token_url)
        .header("DPoP", &proof1)
        .json(&body)
        .send()
        .await
        .map_err(|e| CliError::Http(format!("DPoP token request failed: {e}")))?;

    let final_resp = if first_resp.status() == StatusCode::BAD_REQUEST
        && let Some(dpop_nonce) = first_resp
            .headers()
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    {
        let (proof2, _, _, _) = mint_dpop_proof_jws(
            &signer,
            &opts.dpop_alg,
            "POST",
            &token_url,
            None,
            Some(dpop_nonce),
        )?;
        client
            .post(&token_url)
            .header("DPoP", &proof2)
            .json(&body)
            .send()
            .await
            .map_err(|e| CliError::Http(format!("DPoP nonce retry failed: {e}")))?
    } else {
        first_resp
    };

    let status = final_resp.status();
    let payload: Value = final_resp
        .json()
        .await
        .map_err(|e| CliError::Http(format!("DPoP token json parse: {e}")))?;
    if status != StatusCode::OK {
        return Err(CliError::Http(format!(
            "POST {token_url} returned {status}: {payload}"
        )));
    }

    let access_tok = payload["access_token"].as_str().unwrap_or_default();
    let (rs_proof, _, _, _) = mint_dpop_proof_jws(
        &signer,
        &opts.dpop_alg,
        "GET",
        &token_url,
        Some(access_tok),
        None,
    )?;
    let combined_hdr_bytes =
        "Authorization: DPoP ".len() + access_tok.len() + "DPoP: ".len() + rs_proof.len();
    if combined_hdr_bytes >= MAX_DPOP_COMBINED_HEADER_BYTES {
        return Err(CliError::Verify(format!(
            "DPOP_HEADER_BUDGET_EXCEEDED: {combined_hdr_bytes} B >= {MAX_DPOP_COMBINED_HEADER_BYTES} B"
        )));
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "token": payload,
            "dpop_jkt": jkt,
            "dpop_alg": opts.dpop_alg,
            "combined_header_budget_bytes": combined_hdr_bytes,
            "max_header_budget_bytes": MAX_DPOP_COMBINED_HEADER_BYTES,
        }))?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_args::{SalusCommand, parse_cli_args};
    use crate::cmd_quickstart::run_quickstart_init;
    use iam_pqc_sdk::verify_dpop_proof;
    use kernel_pqc::{ALG_ED25519_RFC9864, SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073};

    #[test]
    fn cli_dpop_pqc_roundtrip_and_quickstart_env_0600() {
        let seed = "5a".repeat(32);
        let signer = build_dpop_signer(Some(&seed)).unwrap();
        for alg in [
            ALG_ED25519_RFC9864,
            SUITE_SIG_MLDSA65_AKP,
            SUITE_SIG_RFC10073,
        ] {
            let (jws, jkt, htu, _) = mint_dpop_proof_jws(
                &signer,
                alg,
                "POST",
                "http://127.0.0.1:8460/t/lastro/oauth2/token?foo=1",
                Some("sample_tok"),
                None,
            )
            .unwrap();
            let v = verify_dpop_proof(
                &jws,
                "POST",
                &htu,
                Some("sample_tok"),
                Some(&jkt),
                Utc::now(),
                60,
            )
            .unwrap();
            assert_eq!(v.jkt, jkt);
        }

        let dir = std::env::temp_dir().join(format!("salus-cli-ut-{}", Uuid::now_v7()));
        let env_p = dir.join(".env");
        run_quickstart_init(&env_p, false).unwrap();
        assert!(
            !std::fs::read_to_string(&env_p)
                .unwrap()
                .contains("CHANGE_ME_")
        );
        let cmd = parse_cli_args(&["kat-bench".into(), "--iterations=16".into()]).unwrap();
        assert_eq!(cmd, SalusCommand::KatBench { iterations: 16 });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
