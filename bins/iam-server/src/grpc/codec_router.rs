#![allow(clippy::result_large_err)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use axum::routing::post;
use http::Request;
use http::uri::PathAndQuery;
use tonic::codec::ProstCodec;
use tonic::metadata::MetadataValue;
use tonic::server::UnaryService;
use tonic::{Request as TonicReq, Response as TonicResp, Status};

use crate::grpc::{proto, service};
use crate::state::IamAppState;

struct FnUnary<Req, Resp, F> {
    f: F,
    _marker: std::marker::PhantomData<fn(Req) -> Resp>,
}

impl<Req, Resp, F, Fut> UnaryService<Req> for FnUnary<Req, Resp, F>
where
    F: FnMut(TonicReq<Req>) -> Fut,
    Fut: Future<Output = Result<Resp, Status>> + Send + 'static,
{
    type Response = Resp;
    type Future = Pin<Box<dyn Future<Output = Result<TonicResp<Resp>, Status>> + Send>>;

    fn call(&mut self, request: TonicReq<Req>) -> Self::Future {
        let fut = (self.f)(request);
        Box::pin(async move { fut.await.map(TonicResp::new) })
    }
}

async fn handle_unary<Req, Resp, F, Fut>(req: Request<Body>, handler: F) -> Response
where
    Req: prost::Message + Default + 'static,
    Resp: prost::Message + Default + 'static,
    F: FnMut(TonicReq<Req>) -> Fut,
    Fut: Future<Output = Result<Resp, Status>> + Send + 'static,
{
    let mut grpc = tonic::server::Grpc::new(ProstCodec::<Resp, Req>::default());
    let svc = FnUnary {
        f: handler,
        _marker: std::marker::PhantomData,
    };
    let resp = grpc.unary(svc, req).await;
    resp.map(Body::new)
}

/// Builds the `:8461` HTTP/2 gRPC `sovereign.iam.authz.v1.AuthzService` router (`authz-v1.proto`).
pub fn build_grpc_router(state: Arc<IamAppState>) -> Router {
    Router::new()
        .route(
            "/sovereign.iam.authz.v1.AuthzService/Check",
            post(
                |State(s): State<Arc<IamAppState>>, req: Request<Body>| async move {
                    handle_unary(req, move |r| service::rpc_check(s.clone(), r)).await
                },
            ),
        )
        .route(
            "/sovereign.iam.authz.v1.AuthzService/BatchCheck",
            post(
                |State(s): State<Arc<IamAppState>>, req: Request<Body>| async move {
                    handle_unary(req, move |r| service::rpc_batch_check(s.clone(), r)).await
                },
            ),
        )
        .route(
            "/sovereign.iam.authz.v1.AuthzService/Expand",
            post(
                |State(s): State<Arc<IamAppState>>, req: Request<Body>| async move {
                    handle_unary(req, move |r| service::rpc_expand(s.clone(), r)).await
                },
            ),
        )
        .route(
            "/sovereign.iam.authz.v1.AuthzService/ListObjects",
            post(
                |State(s): State<Arc<IamAppState>>, req: Request<Body>| async move {
                    handle_unary(req, move |r| service::rpc_list_objects(s.clone(), r)).await
                },
            ),
        )
        .route(
            "/sovereign.iam.authz.v1.AuthzService/LookupSubjects",
            post(
                |State(s): State<Arc<IamAppState>>, req: Request<Body>| async move {
                    handle_unary(req, move |r| service::rpc_lookup_subjects(s.clone(), r)).await
                },
            ),
        )
        .route(
            "/sovereign.iam.authz.v1.AuthzService/WriteTuples",
            post(
                |State(s): State<Arc<IamAppState>>, req: Request<Body>| async move {
                    handle_unary(req, move |r| service::rpc_write_tuples(s.clone(), r)).await
                },
            ),
        )
        .route(
            "/sovereign.iam.authz.v1.AuthzService/IntrospectToken",
            post(
                |State(s): State<Arc<IamAppState>>, req: Request<Body>| async move {
                    handle_unary(req, move |r| service::rpc_introspect_token(s.clone(), r)).await
                },
            ),
        )
        .with_state(state)
}

/// Typed HTTP/2 gRPC client for `sovereign.iam.authz.v1.AuthzService` (`:8461`).
#[derive(Clone)]
pub struct AuthzGrpcClient {
    inner: tonic::client::Grpc<tonic::transport::Channel>,
    bearer_token: Option<String>,
}

impl AuthzGrpcClient {
    pub async fn connect(endpoint: String) -> Result<Self, tonic::transport::Error> {
        let ch = tonic::transport::Endpoint::from_shared(endpoint)?
            .connect()
            .await?;
        Ok(Self {
            inner: tonic::client::Grpc::new(ch),
            bearer_token: None,
        })
    }

    #[must_use]
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    async fn call_unary<Req, Resp>(&mut self, path: &'static str, req: Req) -> Result<Resp, Status>
    where
        Req: prost::Message + 'static,
        Resp: prost::Message + Default + 'static,
    {
        self.inner
            .ready()
            .await
            .map_err(|e| Status::unavailable(format!("gRPC channel not ready: {e}")))?;
        let mut tonic_req = TonicReq::new(req);
        if let Some(ref tok) = self.bearer_token {
            let header_val = MetadataValue::try_from(format!("Bearer {tok}"))
                .map_err(|_| Status::invalid_argument("invalid Bearer token characters"))?;
            tonic_req.metadata_mut().insert("authorization", header_val);
        }
        let codec = ProstCodec::<Req, Resp>::default();
        let pq = PathAndQuery::from_static(path);
        let resp = self.inner.unary(tonic_req, pq, codec).await?;
        Ok(resp.into_inner())
    }

    pub async fn check(
        &mut self,
        req: proto::CheckRequest,
    ) -> Result<proto::CheckResponse, Status> {
        self.call_unary("/sovereign.iam.authz.v1.AuthzService/Check", req)
            .await
    }

    pub async fn batch_check(
        &mut self,
        req: proto::BatchCheckRequest,
    ) -> Result<proto::BatchCheckResponse, Status> {
        self.call_unary("/sovereign.iam.authz.v1.AuthzService/BatchCheck", req)
            .await
    }

    pub async fn write_tuples(
        &mut self,
        req: proto::WriteTuplesRequest,
    ) -> Result<proto::WriteTuplesResponse, Status> {
        self.call_unary("/sovereign.iam.authz.v1.AuthzService/WriteTuples", req)
            .await
    }

    pub async fn introspect_token(
        &mut self,
        req: proto::IntrospectTokenRequest,
    ) -> Result<proto::IntrospectTokenResponse, Status> {
        self.call_unary("/sovereign.iam.authz.v1.AuthzService/IntrospectToken", req)
            .await
    }
}
