use std::sync::Arc;

use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};

use crate::application::argon2_bulkhead::Argon2Bulkhead;
use crate::application::passkey_crypto::mint_phantom_cookie_session;
use crate::application::totp::verify_totp_code_6_returning_step;
use crate::domain::models::{
    AuthenticatedPrincipalView, IssuedPhantomCookie, NewPrincipalInput, PrincipalKind,
    PrincipalRecord, PrincipalStatus, sha256_hex_digest,
};
use crate::domain::ports::AuthnRepository;

#[derive(Debug, Clone)]
pub struct RegisterInput {
    pub tenant_id: TenantId,
    pub email: String,
    pub password: String,
    pub display_name: String,
}

#[derive(Debug, Clone)]
pub struct LoginInput {
    pub tenant_id: TenantId,
    pub email: String,
    pub password: String,
    pub totp_code: Option<String>,
    pub session_ttl_seconds: i64,
    pub lockout_max_attempts: i16,
    pub lockout_window_seconds: i64,
    pub client_ip: Option<String>,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct LoginOutcome {
    pub principal: PrincipalRecord,
    pub cookie: IssuedPhantomCookie,
}

/// Primary IdP password + TOTP + Phantom 256-bit session authentication orchestrator (`AD-03`, `AD-04`, `F-15`).
pub struct AuthnService {
    repo: Arc<dyn AuthnRepository>,
    argon2: Arc<Argon2Bulkhead>,
}

impl AuthnService {
    #[must_use]
    pub fn new(repo: Arc<dyn AuthnRepository>, argon2: Arc<Argon2Bulkhead>) -> Self {
        Self { repo, argon2 }
    }

    pub async fn register_principal(
        &self,
        input: RegisterInput,
    ) -> Result<PrincipalRecord, KernelError> {
        let email_norm = normalize_email(&input.email)?;
        let display = input.display_name.trim().to_owned();
        if !(2..=120).contains(&display.len()) {
            return Err(KernelError::validation_field(
                "display_name",
                "must be between 2 and 120 characters",
            ));
        }
        let phc = self.argon2.hash_password(&input.password).await?;

        self.repo
            .create_principal(NewPrincipalInput {
                id: PrincipalId::new(),
                tenant_id: input.tenant_id,
                principal_kind: PrincipalKind::Human,
                email: input.email.trim().to_owned(),
                email_normalized: email_norm,
                email_verified: false,
                display_name: display,
                password_argon2id_hash: Some(phc),
            })
            .await
    }

    /// Authenticates via Argon2id bulkhead with constant-time dummy verification on missing email (`AC-2`)
    /// and RFC 6238 §5.2 TOTP lockout + single-use 30s step anti-replay (`F-15`).
    pub async fn login_password(&self, input: LoginInput) -> Result<LoginOutcome, KernelError> {
        let email_norm = normalize_email(&input.email)?;
        let found = self
            .repo
            .find_principal_with_hash(input.tenant_id, &email_norm)
            .await?;

        let Some((principal, maybe_hash)) = found else {
            self.argon2.verify_dummy_password(&input.password).await?;
            return Err(KernelError::Unauthorized(
                "invalid email or password".to_owned(),
            ));
        };

        if principal.status == PrincipalStatus::Offboarded {
            self.argon2.verify_dummy_password(&input.password).await?;
            return Err(KernelError::Locked(
                "account offboarded by corporate SCIM directory".to_owned(),
            ));
        }
        if principal.status == PrincipalStatus::Locked
            || principal
                .locked_until
                .is_some_and(|until| until > input.now)
        {
            return Err(KernelError::Locked(
                "account temporarily locked due to failed login attempts".to_owned(),
            ));
        }

        let Some(phc_hash) = maybe_hash else {
            self.argon2.verify_dummy_password(&input.password).await?;
            return Err(KernelError::Unauthorized(
                "invalid email or password".to_owned(),
            ));
        };

        let clamped_attempts = input.lockout_max_attempts.clamp(3, 20);
        let clamped_window = input.lockout_window_seconds.clamp(60, 86_400);

        let valid = self
            .argon2
            .verify_password(&input.password, &phc_hash)
            .await?;
        if !valid {
            self.repo
                .record_failed_login(
                    input.tenant_id,
                    principal.id,
                    clamped_attempts,
                    clamped_window,
                    input.now,
                )
                .await?;
            return Err(KernelError::Unauthorized(
                "invalid email or password".to_owned(),
            ));
        }

        let mut amr = vec!["pwd".to_owned()];
        if principal.mfa_totp_enabled {
            let Some(code) = input.totp_code.as_deref() else {
                self.repo
                    .record_failed_login(
                        input.tenant_id,
                        principal.id,
                        clamped_attempts,
                        clamped_window,
                        input.now,
                    )
                    .await?;
                return Err(KernelError::Unauthorized(
                    "TOTP MFA code required for this principal".to_owned(),
                ));
            };
            let seed = principal.totp_encrypted_seed.as_deref().ok_or_else(|| {
                KernelError::Internal("principal TOTP enabled without seed".to_owned())
            })?;
            let Some(matched_step) = verify_totp_code_6_returning_step(seed, code, input.now)?
            else {
                self.repo
                    .record_failed_login(
                        input.tenant_id,
                        principal.id,
                        clamped_attempts,
                        clamped_window,
                        input.now,
                    )
                    .await?;
                return Err(KernelError::Unauthorized(
                    "invalid TOTP MFA code".to_owned(),
                ));
            };
            let fresh_step = self
                .repo
                .try_claim_totp_step(input.tenant_id, principal.id, matched_step, input.now)
                .await?;
            if !fresh_step {
                self.repo
                    .record_failed_login(
                        input.tenant_id,
                        principal.id,
                        clamped_attempts,
                        clamped_window,
                        input.now,
                    )
                    .await?;
                return Err(KernelError::Unauthorized(
                    "TOTP MFA code already used in this 30-second window".to_owned(),
                ));
            }
            amr.push("otp".to_owned());
        }

        self.repo
            .reset_failed_login(input.tenant_id, principal.id, input.now)
            .await?;

        let cookie = mint_phantom_cookie_session(
            self.repo.as_ref(),
            input.tenant_id,
            principal.id,
            amr,
            input.session_ttl_seconds,
            input.client_ip,
            input.now,
        )
        .await?;

        Ok(LoginOutcome { principal, cookie })
    }

    /// Mints a Phantom session directly after upstream Federation exchange (`AD-04`, `AD-07`).
    pub async fn issue_federated_phantom_session(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        amr: Vec<String>,
        session_ttl_seconds: i64,
        client_ip: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<IssuedPhantomCookie, KernelError> {
        mint_phantom_cookie_session(
            self.repo.as_ref(),
            tenant_id,
            principal_id,
            amr,
            session_ttl_seconds,
            client_ip,
            now,
        )
        .await
    }

    pub async fn authenticate_phantom_token(
        &self,
        raw_token: &str,
        now: DateTime<Utc>,
    ) -> Result<AuthenticatedPrincipalView, KernelError> {
        let hash = sha256_hex_digest(raw_token);
        let view = self
            .repo
            .find_active_session_by_hash(&hash, now)
            .await?
            .ok_or_else(|| {
                KernelError::Unauthorized("session invalid, revoked, or expired".to_owned())
            })?;

        if view.principal_status != PrincipalStatus::Active {
            return Err(KernelError::Locked(
                "principal account locked or offboarded".to_owned(),
            ));
        }
        Ok(view)
    }

    pub async fn logout_session(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<(), KernelError> {
        self.repo.revoke_session(tenant_id, session_id).await
    }

    pub async fn hash_password_only(&self, raw_password: &str) -> Result<String, KernelError> {
        self.argon2.hash_password_min_len(raw_password, 8).await
    }
}

pub fn normalize_email(raw: &str) -> Result<String, KernelError> {
    let norm = raw.trim().to_ascii_lowercase();
    if !(3..=320).contains(&norm.len()) || !norm.contains('@') {
        return Err(KernelError::validation_field(
            "email",
            "must be a valid email address (3..=320 chars)",
        ));
    }
    Ok(norm)
}
