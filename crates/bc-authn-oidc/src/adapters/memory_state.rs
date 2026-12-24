use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use kernel_types::{PrincipalId, SessionId, TenantId};
use uuid::Uuid;

use crate::domain::models::{PasskeyCredentialRecord, PhantomSessionRecord, PrincipalRecord};
use crate::domain::oauth_models::{AuthorizationCodeRecord, ParRequestRecord, RefreshTokenRecord};

#[derive(Clone)]
pub(crate) struct StoredSession {
    pub record: PhantomSessionRecord,
    pub token_sha256: String,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Clone)]
pub(crate) struct StoredRefresh {
    pub record: RefreshTokenRecord,
    pub consumed_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Default)]
pub(crate) struct AuthnMemoryState {
    pub principals: HashMap<(TenantId, PrincipalId), (PrincipalRecord, Option<String>)>,
    pub sessions: HashMap<SessionId, StoredSession>,
    pub passkeys: Vec<PasskeyCredentialRecord>,
    pub pars: HashMap<(TenantId, String), (ParRequestRecord, bool)>,
    pub auth_codes: HashMap<String, (AuthorizationCodeRecord, bool)>,
    pub refresh_tokens: HashMap<String, StoredRefresh>,
    pub revoked_jtis: HashSet<(TenantId, Uuid)>,
}
