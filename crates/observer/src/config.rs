//! The observer's configuration: the bearer token callers must present, and
//! the named checks. Everything an agent can ask for is one of these names.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::checks::CheckConfig;

/// What the service needs to start.
pub struct Settings {
    /// `sha256(token)`, compared in constant time.
    token_sha256: [u8; 32],
    /// The named checks an agent may ask for.
    pub checks: BTreeMap<String, CheckConfig>,
}

impl Settings {
    /// Build from the raw token and the configured checks.
    pub fn new(token: &str, checks: BTreeMap<String, CheckConfig>) -> Result<Self, String> {
        let token = token.trim();
        if token.len() < 16 {
            return Err("the observer token is shorter than 16 bytes".into());
        }
        let token_sha256: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        Ok(Self { token_sha256, checks })
    }

    pub(crate) fn authorised(&self, presented: Option<&str>) -> bool {
        use subtle::ConstantTimeEq;
        let Some(presented) = presented else { return false };
        let digest: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        self.token_sha256.ct_eq(&digest).into()
    }
}
