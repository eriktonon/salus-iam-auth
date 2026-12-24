//! Protobuf v3 wire structs matching `docs/contracts/authz-v1.proto` (`package sovereign.iam.authz.v1`).

use std::collections::HashMap;

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Consistency {
    #[prost(int32, tag = "1")]
    pub mode: i32,
    #[prost(uint64, tag = "2")]
    pub at_least_as_fresh_zookie: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CaveatContext {
    #[prost(string, tag = "1")]
    pub client_ip: String,
    #[prost(string, repeated, tag = "2")]
    pub amr: Vec<String>,
    #[prost(string, tag = "3")]
    pub request_time_rfc3339: String,
    #[prost(map = "string, string", tag = "4")]
    pub attributes: HashMap<String, String>,
    #[prost(map = "string, int64", tag = "5")]
    pub numeric_attributes: HashMap<String, i64>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CaveatBinding {
    #[prost(string, tag = "1")]
    pub caveat_name: String,
    #[prost(string, tag = "2")]
    pub params_json: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RelationshipTuple {
    #[prost(string, tag = "1")]
    pub object: String,
    #[prost(string, tag = "2")]
    pub relation: String,
    #[prost(string, tag = "3")]
    pub subject: String,
    #[prost(message, optional, tag = "4")]
    pub caveat: Option<CaveatBinding>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CheckRequest {
    #[prost(string, tag = "1")]
    pub tenant_id: String,
    #[prost(string, tag = "2")]
    pub subject: String,
    #[prost(string, tag = "3")]
    pub relation: String,
    #[prost(string, tag = "4")]
    pub object: String,
    #[prost(message, optional, tag = "5")]
    pub consistency: Option<Consistency>,
    #[prost(message, optional, tag = "6")]
    pub context: Option<CaveatContext>,
    #[prost(string, tag = "7")]
    pub correlation_id: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CheckResponse {
    #[prost(bool, tag = "1")]
    pub allowed: bool,
    #[prost(uint64, tag = "2")]
    pub evaluated_zookie: u64,
    #[prost(string, tag = "3")]
    pub resolution_path: String,
    #[prost(uint32, tag = "4")]
    pub visited_hops: u32,
    #[prost(uint64, tag = "5")]
    pub latency_micros: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BatchCheckItem {
    #[prost(string, tag = "1")]
    pub subject: String,
    #[prost(string, tag = "2")]
    pub relation: String,
    #[prost(string, tag = "3")]
    pub object: String,
    #[prost(message, optional, tag = "4")]
    pub context: Option<CaveatContext>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BatchCheckRequest {
    #[prost(string, tag = "1")]
    pub tenant_id: String,
    #[prost(message, optional, tag = "2")]
    pub consistency: Option<Consistency>,
    #[prost(message, repeated, tag = "3")]
    pub checks: Vec<BatchCheckItem>,
    #[prost(string, tag = "4")]
    pub correlation_id: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BatchCheckResponse {
    #[prost(uint64, tag = "1")]
    pub evaluated_zookie: u64,
    #[prost(message, repeated, tag = "2")]
    pub results: Vec<CheckResponse>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExpandRequest {
    #[prost(string, tag = "1")]
    pub tenant_id: String,
    #[prost(string, tag = "2")]
    pub relation: String,
    #[prost(string, tag = "3")]
    pub object: String,
    #[prost(message, optional, tag = "4")]
    pub consistency: Option<Consistency>,
    #[prost(string, tag = "5")]
    pub correlation_id: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct UsersetTreeNode {
    #[prost(string, tag = "1")]
    pub node_kind: String,
    #[prost(string, tag = "2")]
    pub label: String,
    #[prost(string, repeated, tag = "3")]
    pub direct_subjects: Vec<String>,
    #[prost(message, repeated, tag = "4")]
    pub children: Vec<UsersetTreeNode>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExpandResponse {
    #[prost(uint64, tag = "1")]
    pub evaluated_zookie: u64,
    #[prost(message, optional, tag = "2")]
    pub root: Option<UsersetTreeNode>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListObjectsRequest {
    #[prost(string, tag = "1")]
    pub tenant_id: String,
    #[prost(string, tag = "2")]
    pub subject: String,
    #[prost(string, tag = "3")]
    pub relation: String,
    #[prost(string, tag = "4")]
    pub object_type: String,
    #[prost(message, optional, tag = "5")]
    pub consistency: Option<Consistency>,
    #[prost(message, optional, tag = "6")]
    pub context: Option<CaveatContext>,
    #[prost(uint32, tag = "7")]
    pub limit: u32,
    #[prost(string, tag = "8")]
    pub correlation_id: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListObjectsResponse {
    #[prost(uint64, tag = "1")]
    pub evaluated_zookie: u64,
    #[prost(string, repeated, tag = "2")]
    pub object_ids: Vec<String>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LookupSubjectsRequest {
    #[prost(string, tag = "1")]
    pub tenant_id: String,
    #[prost(string, tag = "2")]
    pub object: String,
    #[prost(string, tag = "3")]
    pub relation: String,
    #[prost(string, tag = "4")]
    pub subject_type: String,
    #[prost(message, optional, tag = "5")]
    pub consistency: Option<Consistency>,
    #[prost(message, optional, tag = "6")]
    pub context: Option<CaveatContext>,
    #[prost(string, tag = "7")]
    pub correlation_id: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LookupSubjectsResponse {
    #[prost(uint64, tag = "1")]
    pub evaluated_zookie: u64,
    #[prost(string, repeated, tag = "2")]
    pub subject_ids: Vec<String>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct WriteTuplesRequest {
    #[prost(string, tag = "1")]
    pub tenant_id: String,
    #[prost(message, repeated, tag = "2")]
    pub writes: Vec<RelationshipTuple>,
    #[prost(message, repeated, tag = "3")]
    pub deletes: Vec<RelationshipTuple>,
    #[prost(string, tag = "4")]
    pub idempotency_key: String,
    #[prost(string, tag = "5")]
    pub correlation_id: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct WriteTuplesResponse {
    #[prost(uint64, tag = "1")]
    pub zookie: u64,
    #[prost(uint32, tag = "2")]
    pub written_count: u32,
    #[prost(uint32, tag = "3")]
    pub deleted_count: u32,
    #[prost(string, tag = "4")]
    pub committed_at_rfc3339: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct IntrospectTokenRequest {
    #[prost(string, tag = "1")]
    pub tenant_id: String,
    #[prost(string, tag = "2")]
    pub raw_token: String,
    #[prost(string, tag = "3")]
    pub correlation_id: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct IntrospectTokenResponse {
    #[prost(bool, tag = "1")]
    pub active: bool,
    #[prost(string, tag = "2")]
    pub token_format: String,
    #[prost(string, tag = "3")]
    pub principal_id: String,
    #[prost(string, tag = "4")]
    pub tenant_id: String,
    #[prost(string, repeated, tag = "5")]
    pub scopes: Vec<String>,
    #[prost(string, repeated, tag = "6")]
    pub amr: Vec<String>,
    #[prost(int64, tag = "7")]
    pub exp_unix: i64,
    #[prost(string, tag = "8")]
    pub suite_id: String,
    #[prost(string, tag = "9")]
    pub delegation_id: String,
    #[prost(string, tag = "10")]
    pub artifact_sha256: String,
}
