#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod error;
pub mod ids;
pub mod pagination;

pub use error::{ApiErrorEnvelope, KernelError};
pub use ids::{
    AppId, CorrelationId, PrincipalId, SessionId, TenantId, VaultRef, Zookie, validate_tenant_slug,
};
pub use pagination::{PaginatedResponse, PaginationQuery};
