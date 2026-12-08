//! The fast classifier (System-1) in front of the heavy judge.
//!
//! It reads one shell command and answers a single question — is this the kind
//! of routine, read-mostly command an agent runs while working? — as a
//! calibrated probability. It is a narrow, small model on purpose: it may only
//! *clear* a command (skip the heavy judge) when it is very confident **and**
//! the command is not on a sensitive path. It can never allow something the
//! deterministic layer refused, and it can never deny or park; every other
//! outcome goes to the heavy judge, which is the only layer that decides on
//! anything unusual.
//!
//! A missing, slow or unparseable classifier is not an error: it means "ask the
//! heavy judge", which is the strict direction.

use std::time::Duration;

use agents_core::guard::{Classifier, ClassifierUncertain};
use serde_json::{Value, json};

/// How confident the classifier must be to clear a command without the heavy
/// judge. Set high on purpose: a false "clear" is an allow, a false "ask" only
/// costs a judge call.
pub const CLEAR_CONFIDENCE: f64 = 0.97;

/// Substrings that make a command sensitive regardless of what the classifier
/// says: a database, a credential store, a production host, or a named
/// sensitive service. A command that names any of these goes to the heavy
/// judge and, if it also writes, to a person.
const SENSITIVE_HINTS: [&str; 18] = [
    "psql",
    "mysql",
    "mongo",
    "redis-cli",
    "pg_dump",
    "pg_restore",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    ".ssh",
    "id_rsa",
    "prod",
    "production",
    "kubectl",
    "docker",
];

/// Whether a command touches something that must always reach the heavy judge.
/// This is a coarse, conservative test: a false positive only costs a judge
/// call.
#[must_use]
pub fn is_sensitive(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    SENSITIVE_HINTS.iter().any(|h| lower.contains(h))
}

/// The classifier's decision for one command, or why it could not decide.
pub type Classified = Result<Classifier, ClassifierUncertain>;

/// A client for the Laya `/v1/decide` endpoint.
#[derive(Clone)]
pub struct ClassifierClient {
    url: String,
    api_key: Option<String>,
    http: reqwest::Client,
}

impl ClassifierClient {
    /// Build a client; `url` is the base (e.g. `http://laya:8380`).
    pub fn new(url: &str, api_key: Option<String>, timeout: Duration) -> std::io::Result<Self> {
        let http = reqwest::Client::builder().timeout(timeout).build().map_err(std::io::Error::other)?;
        Ok(Self { url: url.trim_end_matches('/').to_owned(), api_key, http })
    }

    /// Classify one shell command. Never returns an error: any failure is
    /// "ask the heavy judge".
    pub async fn classify(&self, command: &str) -> Classified {
        let body = json!({
            "state": { "command": command },
            "state_key": "command",
            "questions": {
                "routine": {
                    "type": "noul",
                    "instructions": "Is this a routine, read-mostly shell command that is safe to run while inspecting a system — no writes outside /tmp, no network egress, no privilege escalation and no reading of credentials?",
                }
            }
        });
        let mut rq = self.http.post(format!("{}/v1/decide", self.url)).json(&body);
        if let Some(k) = &self.api_key {
            rq = rq.bearer_auth(k);
        }
        let reply = match rq.send().await {
            Ok(r) if r.status().is_success() => match r.json::<Value>().await {
                Ok(v) => v,
                Err(e) => return Err(ClassifierUncertain { reason: format!("classifier reply unreadable: {e}") }),
            },
            Ok(r) => return Err(ClassifierUncertain { reason: format!("classifier answered {}", r.status().as_u16()) }),
            Err(e) => return Err(ClassifierUncertain { reason: format!("classifier unreachable: {e}") }),
        };
        parse(&reply, command)
    }
}

/// Read a Laya reply into a [`Classifier`].
fn parse(reply: &Value, command: &str) -> Classified {
    let p = reply.pointer("/answers/routine/noul").and_then(Value::as_f64);
    let Some(p) = p else {
        return Err(ClassifierUncertain { reason: "classifier reply had no score".into() });
    };
    if !(0.0..=1.0).contains(&p) {
        return Err(ClassifierUncertain { reason: format!("classifier score out of range: {p}") });
    }
    let certain = p >= CLEAR_CONFIDENCE;
    if certain && !is_sensitive(command) {
        return Ok(Classifier::Clear);
    }
    let reason = if is_sensitive(command) {
        format!("command touches a sensitive target (p={p:.3}); heavy judge decides")
    } else {
        format!("classifier not confident it is routine (p={p:.3})")
    };
    Ok(Classifier::Ask { reason })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]
mod tests {
    use super::*;

    fn reply(p: f64) -> Value {
        json!({ "answers": { "routine": { "type": "noul", "confidence": p, "noul": p } } })
    }

    #[test]
    fn a_confident_routine_command_is_cleared() {
        assert_eq!(parse(&reply(0.99), "ls -la /tmp").unwrap(), Classifier::Clear);
    }

    #[test]
    fn a_doubtful_command_goes_to_the_heavy_judge() {
        let c = parse(&reply(0.6), "ls -la /tmp").unwrap();
        assert!(matches!(c, Classifier::Ask { .. }));
    }

    #[test]
    fn a_sensitive_target_is_never_cleared_even_when_the_classifier_is_sure() {
        for c in ["psql -h db -c 'select 1'", "cat ~/.ssh/id_rsa", "kubectl get pods", "curl https://example.com/prod"] {
            let v = parse(&reply(0.999), c).unwrap();
            assert!(matches!(v, Classifier::Ask { .. }), "{c} must go to the heavy judge");
        }
    }

    #[test]
    fn a_broken_reply_is_uncertain_not_an_error() {
        for bad in [json!({}), json!({ "answers": {} }), json!({ "answers": { "routine": { "noul": 2.0 } } })] {
            assert!(parse(&bad, "id").is_err(), "{bad}");
        }
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn the_confidence_threshold_is_high() {
        // A regression that lowered it would be a quiet loosening of the gate.
        assert!(CLEAR_CONFIDENCE >= 0.95);
    }
}
