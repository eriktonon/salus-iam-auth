#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Composition Root for Sovereign IAM (`:8460` REST/OIDC/SCIM + `:8461` gRPC AuthZ + `:8462` Metrics).

pub mod auth_bearer;
pub mod auth_extract;
pub mod auth_rbac;
pub mod bridges;
pub mod config;
pub mod grpc;
pub mod handlers;
pub mod server_runtime;
pub mod state;

pub use auth_extract::PeerClientIp;
pub use grpc::codec_router::{AuthzGrpcClient, build_grpc_router};
pub use handlers::{build_metrics_router, build_rest_router};
pub use state::{IamAppState, IamServerConfig};
