use serde::{Deserialize, Serialize};

use crate::error::KernelError;

/// Canonical pagination query (`page >= 1`, `1 <= limit <= 100`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaginationQuery {
    #[serde(default = "default_page")]
    pub page: u32,
    #[serde(default = "default_limit")]
    pub limit: u32,
}

const fn default_page() -> u32 {
    1
}

const fn default_limit() -> u32 {
    20
}

impl Default for PaginationQuery {
    fn default() -> Self {
        Self { page: 1, limit: 20 }
    }
}

impl PaginationQuery {
    pub fn validate(self) -> Result<Self, KernelError> {
        if self.page < 1 {
            return Err(KernelError::validation_field("page", "must be >= 1"));
        }
        if !(1..=100).contains(&self.limit) {
            return Err(KernelError::validation_field(
                "limit",
                "must be between 1 and 100",
            ));
        }
        Ok(self)
    }

    #[must_use]
    pub fn offset(self) -> i64 {
        let p = i64::from(self.page.saturating_sub(1));
        p.saturating_mul(i64::from(self.limit))
    }

    #[must_use]
    pub const fn limit_i64(self) -> i64 {
        self.limit as i64
    }
}

/// Canonical paginated list envelope (`{ data, total, page, limit }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaginatedResponse<T> {
    pub data: Vec<T>,
    pub total: u64,
    pub page: u32,
    pub limit: u32,
}

impl<T> PaginatedResponse<T> {
    #[must_use]
    pub const fn new(data: Vec<T>, total: u64, query: PaginationQuery) -> Self {
        Self {
            data,
            total,
            page: query.page,
            limit: query.limit,
        }
    }
}
