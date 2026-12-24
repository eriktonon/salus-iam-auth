use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::error::KernelError;

macro_rules! define_uuid_newtype {
    ($name:ident) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            #[must_use]
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            #[must_use]
            pub const fn as_uuid(self) -> Uuid {
                self.0
            }

            #[must_use]
            pub const fn into_uuid(self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

define_uuid_newtype!(TenantId);
define_uuid_newtype!(AppId);
define_uuid_newtype!(PrincipalId);
define_uuid_newtype!(SessionId);
define_uuid_newtype!(CorrelationId);

/// Monotonic Zanzibar causal consistency token serialized as decimal string to preserve `> 2^53` precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Zookie(pub u64);

impl Zookie {
    #[must_use]
    pub const fn zero() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn from_u64(val: u64) -> Self {
        Self(val)
    }

    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    #[must_use]
    pub const fn is_at_least_as_fresh(self, required: Self) -> bool {
        self.0 >= required.0
    }

    pub fn parse_decimal(raw: &str) -> Result<Self, KernelError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 20 || !trimmed.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(KernelError::validation_field(
                "zookie",
                "must be an unsigned decimal integer string",
            ));
        }
        let val = u64::from_str(trimmed)
            .map_err(|_| KernelError::validation_field("zookie", "zookie u64 overflow"))?;
        Ok(Self(val))
    }
}

impl fmt::Display for Zookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for Zookie {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for Zookie {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse_decimal(&s).map_err(serde::de::Error::custom)
    }
}

/// Validated opaque reference pointing to an external Vault secret (`^vault://[a-zA-Z0-9/_-]+$`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VaultRef(String);

impl VaultRef {
    pub fn parse(raw: impl Into<String>) -> Result<Self, KernelError> {
        let value = raw.into();
        let Some(rest) = value.strip_prefix("vault://") else {
            return Err(KernelError::validation_field(
                "vault_ref",
                "must start with vault://",
            ));
        };
        if rest.is_empty() || rest.len() > 256 || rest.contains("..") {
            return Err(KernelError::validation_field(
                "vault_ref",
                "invalid vault path length or traversal",
            ));
        }
        let valid_chars = rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'));
        if !valid_chars {
            return Err(KernelError::validation_field(
                "vault_ref",
                "must match ^vault://[a-zA-Z0-9/_-]+$",
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn vault_path(&self) -> &str {
        self.0.strip_prefix("vault://").unwrap_or(&self.0)
    }
}

impl fmt::Display for VaultRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for VaultRef {
    type Error = KernelError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<VaultRef> for String {
    fn from(value: VaultRef) -> Self {
        value.0
    }
}

/// Validates tenant slug format (`^[a-z0-9][a-z0-9-]{1,62}$`).
pub fn validate_tenant_slug(raw: &str) -> Result<String, KernelError> {
    let norm = raw.trim().to_ascii_lowercase();
    let bytes = norm.as_bytes();
    if !(2..=63).contains(&bytes.len())
        || !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(KernelError::validation_field(
            "slug",
            "must match ^[a-z0-9][a-z0-9-]{1,62}$",
        ));
    }
    Ok(norm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zookie_decimal_json_roundtrip_and_comparison() {
        let z = Zookie::from_u64(9_007_199_254_740_995);
        let json = serde_json::to_string(&z).unwrap();
        assert_eq!(json, "\"9007199254740995\"");
        let parsed: Zookie = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, z);
        assert!(z.next().is_at_least_as_fresh(z));
        assert!(!Zookie::from_u64(5).is_at_least_as_fresh(Zookie::from_u64(6)));
    }

    #[test]
    fn vault_ref_and_slug_validation() {
        let vr = VaultRef::parse("vault://sovereign-iam/tenants/kek-01").unwrap();
        assert_eq!(vr.vault_path(), "sovereign-iam/tenants/kek-01");
        assert!(VaultRef::parse("vault://../escape").is_err());
        assert_eq!(validate_tenant_slug("acme-prod").unwrap(), "acme-prod");
        assert!(validate_tenant_slug("-bad").is_err());
    }
}
