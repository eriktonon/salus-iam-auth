#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Composition Root for Sovereign IAM (`:8460` REST/OIDC/SCIM/Hosted UI + `:8461` gRPC AuthZ + `:8462` Metrics).

pub mod auth_bearer;
pub mod auth_client;
pub mod auth_dpop;
pub mod auth_extract;
pub mod auth_rbac;
pub mod bridges;
pub mod bridges_oidc_claims;
pub mod config;
pub mod grpc;
pub mod handlers;
pub mod server_runtime;
pub mod state;
pub mod state_vault;
pub mod ui;

pub use auth_extract::PeerClientIp;
pub use config::build_pg_connect_options;
pub use grpc::codec_router::{AuthzGrpcClient, build_grpc_router};
pub use handlers::{build_metrics_router, build_rest_router};
pub use state::{IamAppState, IamServerConfig, SharedInMemoryClusterBacking};
