//! Branded identifier types. Every id that ends up in a Kubernetes object
//! name or label is validated once, at the edge, so the rest of the code
//! can't build a manifest from an unchecked string.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

/// Why an identifier was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind} {value:?}: {reason}")]
pub struct IdError {
    /// Which identifier type rejected the value.
    pub kind: &'static str,
    /// The rejected value.
    pub value: String,
    /// What rule it broke.
    pub reason: &'static str,
}

/// RFC 1123 label: lowercase alphanumerics and '-', starts and ends
/// alphanumeric, at most `max` characters. Kubernetes uses this for names
/// and label values, so ids that become names must pass it.
fn check_dns_label(kind: &'static str, value: &str, max: usize) -> Result<(), IdError> {
    let err = |reason| IdError { kind, value: value.to_owned(), reason };
    if value.is_empty() {
        return Err(err("empty"));
    }
    if value.len() > max {
        return Err(err("too long"));
    }
    if !value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err(err("only a-z, 0-9 and '-' are allowed"));
    }
    if value.starts_with('-') || value.ends_with('-') {
        return Err(err("must start and end with a letter or digit"));
    }
    Ok(())
}

macro_rules! dns_id {
    ($(#[$m:meta])* $name:ident, $kind:literal, $max:expr) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Validate and wrap.
            pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
                let value = value.into();
                check_dns_label($kind, &value, $max)?;
                Ok(Self(value))
            }
            /// The validated string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                Self::new(s).map_err(serde::de::Error::custom)
            }
        }

        impl std::str::FromStr for $name {
            type Err = IdError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }
    };
}

dns_id!(
    /// A template's id, e.g. `pr-reviewer`. Becomes part of object names.
    TemplateId, "template id", 40
);
dns_id!(
    /// An agent's id, e.g. `a-7f3c9e01`. Names its pod, SA and policy.
    AgentId, "agent id", 40
);
dns_id!(
    /// A tool's name as the gateway knows it, e.g. `db-query-ro`.
    ToolName, "tool name", 63
);
dns_id!(
    /// A skill reference, e.g. `code-review`.
    SkillName, "skill name", 63
);
dns_id!(
    /// A named egress target, resolved per deployment, e.g. `llm-api`.
    EgressTarget, "egress target", 63
);

impl AgentId {
    /// `a-` plus 8 lowercase hex digits: always a valid label.
    #[must_use]
    pub fn from_random(n: u32) -> Self {
        Self(format!("a-{n:08x}"))
    }
}

/// Who is asking: a user, an MCP integration or the system itself.
/// Free-form but bounded, since it only lands in logs and labels via hashing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct CallerId(String);

impl CallerId {
    /// Validate and wrap: 1..=128 printable ASCII without spaces.
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        let ok = !value.is_empty()
            && value.len() <= 128
            && value.bytes().all(|b| b.is_ascii_graphic());
        if ok {
            Ok(Self(value))
        } else {
            Err(IdError { kind: "caller id", value, reason: "1-128 printable characters, no spaces" })
        }
    }
    /// The validated string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CallerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CallerId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::new(s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_ids_reject_names_kubernetes_would_reject() {
        for bad in ["", "Upper", "under_score", "-lead", "trail-", "dot.ted", "space d", &"x".repeat(41)] {
            assert!(TemplateId::new(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(TemplateId::new("pr-reviewer").is_ok());
        assert!(AgentId::new("a-7f3c9e01").is_ok());
    }

    #[test]
    fn deserialize_validates() {
        let r: Result<TemplateId, _> = serde_json::from_str("\"../etc\"");
        assert!(r.is_err());
    }

    #[test]
    fn caller_ids_are_bounded() {
        assert!(CallerId::new("mcp:ci-bot").is_ok());
        assert!(CallerId::new("has space").is_err());
        assert!(CallerId::new("").is_err());
    }
}
