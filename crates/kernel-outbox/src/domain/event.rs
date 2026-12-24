use chrono::{DateTime, Utc};
use kernel_types::{CorrelationId, TenantId, Zookie};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::error::OutboxError;

/// CloudEvents v1.0 Transactional Outbox envelope (`V1__kernel_outbox_and_inbox.sql`, `AD-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudEventV1 {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub spec_version: String,
    pub event_type: String,
    pub event_source: String,
    pub subject: Option<String>,
    pub data_content_type: String,
    pub payload: serde_json::Value,
    pub correlation_id: CorrelationId,
    pub traceparent: Option<String>,
    pub zookie: Option<Zookie>,
    pub max_attempts: i32,
}

impl CloudEventV1 {
    #[must_use]
    pub fn new(
        tenant_id: TenantId,
        event_type: impl Into<String>,
        event_source: impl Into<String>,
        subject: Option<String>,
        payload: serde_json::Value,
        correlation_id: CorrelationId,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            tenant_id,
            spec_version: "1.0".to_owned(),
            event_type: event_type.into(),
            event_source: event_source.into(),
            subject,
            data_content_type: "application/json".to_owned(),
            payload,
            correlation_id,
            traceparent: None,
            zookie: None,
            max_attempts: 8,
        }
    }

    #[must_use]
    pub fn with_zookie(mut self, zookie: Zookie) -> Self {
        self.zookie = Some(zookie);
        self
    }

    #[must_use]
    pub fn with_traceparent(mut self, traceparent: Option<String>) -> Self {
        self.traceparent = traceparent;
        self
    }

    pub fn validate(&self) -> Result<(), OutboxError> {
        if self.spec_version != "1.0" {
            return Err(OutboxError::InvalidEvent(
                "CloudEvents spec_version must be 1.0".to_owned(),
            ));
        }
        let et_len = self.event_type.trim().len();
        if !(3..=160).contains(&et_len) {
            return Err(OutboxError::InvalidEvent(
                "event_type length must be between 3 and 160".to_owned(),
            ));
        }
        let src_len = self.event_source.trim().len();
        if !(3..=255).contains(&src_len) {
            return Err(OutboxError::InvalidEvent(
                "event_source length must be between 3 and 255".to_owned(),
            ));
        }
        if !(1..=32).contains(&self.max_attempts) {
            return Err(OutboxError::InvalidEvent(
                "max_attempts must be between 1 and 32".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OutboxRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub spec_version: String,
    pub event_type: String,
    pub event_source: String,
    pub subject: Option<String>,
    pub data_content_type: String,
    pub payload: serde_json::Value,
    pub correlation_id: Uuid,
    pub traceparent: Option<String>,
    pub zookie: Option<i64>,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct InboxDedupEntry {
    pub tenant_id: TenantId,
    pub consumer_name: String,
    pub idempotency_key: String,
    pub request_payload_sha256: Option<String>,
    pub response_status_code: Option<i16>,
    pub response_snapshot: Option<serde_json::Value>,
    pub correlation_id: CorrelationId,
    pub ttl_seconds: i64,
}
