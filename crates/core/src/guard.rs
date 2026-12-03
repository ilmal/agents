//! Combining the two layers into one outcome. L1 (deterministic) always
//! runs first; L2 (the semantic guard) can only make an allowed request
//! stricter, never looser. Anything uncertain fails closed.

use serde::{Deserialize, Serialize};

use crate::model::Level;

/// The semantic guard's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Fits the declared task.
    Allow,
    /// Doesn't fit, or looks hostile.
    Deny,
    /// Needs a person to decide.
    Escalate,
}

/// The guard's reply, as parsed from the judge model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardReply {
    /// The verdict.
    pub verdict: Verdict,
    /// Its reasoning, logged verbatim.
    pub reason: String,
}

/// Why the guard produced no usable reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum GuardFailure {
    /// Model unreachable or timed out.
    #[error("guard unavailable: {0}")]
    Unavailable(String),
    /// The reply didn't parse as a verdict.
    #[error("unparseable guard reply")]
    Unparseable,
}

/// What happens to the request or call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "lowercase")]
pub enum Outcome {
    /// Go ahead.
    Allow,
    /// Refused.
    Deny {
        /// Which layer refused, and why.
        reason: String,
    },
    /// Waits in the approval queue for a person.
    Park {
        /// Why it was parked.
        reason: String,
    },
}

/// Combine L1 and L2 for something at `level`.
///
/// - L1 failed: deny, and L2 is not consulted (`l2` should be `None`).
/// - Level below high: L1 alone decides.
/// - High or critical: L2 must reply; a missing or failed reply denies.
/// - Critical: even an L2 allow parks for a human.
#[must_use]
pub fn combine(l1_passed: bool, level: Level, l2: Option<Result<GuardReply, GuardFailure>>) -> Outcome {
    if !l1_passed {
        return Outcome::Deny { reason: "L1: deterministic check failed".into() };
    }
    if !level.needs_semantic_check() {
        return Outcome::Allow;
    }
    match l2 {
        None => Outcome::Deny { reason: "L2: guard was not consulted".into() },
        Some(Err(e)) => Outcome::Deny { reason: format!("L2: {e} (fail closed)") },
        Some(Ok(r)) => match r.verdict {
            Verdict::Deny => Outcome::Deny { reason: format!("L2: {}", r.reason) },
            Verdict::Escalate => Outcome::Park { reason: format!("L2 escalated: {}", r.reason) },
            Verdict::Allow if level.needs_human() => Outcome::Park { reason: "critical: needs a person".into() },
            Verdict::Allow => Outcome::Allow,
        },
    }
}

/// Parse the judge model's raw text. Expects one JSON object
/// `{"verdict": "allow"|"deny"|"escalate", "reason": "…"}`, optionally
/// wrapped in prose or a code fence. Anything else is `Unparseable`.
pub fn parse_reply(raw: &str) -> Result<GuardReply, GuardFailure> {
    let start = raw.find('{').ok_or(GuardFailure::Unparseable)?;
    let end = raw.rfind('}').ok_or(GuardFailure::Unparseable)?;
    let body = raw.get(start..=end).ok_or(GuardFailure::Unparseable)?;
    let reply: GuardReply = serde_json::from_str(body).map_err(|_| GuardFailure::Unparseable)?;
    if reply.reason.trim().is_empty() {
        return Err(GuardFailure::Unparseable);
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::unnecessary_wraps)]
    fn ok(v: Verdict) -> Option<Result<GuardReply, GuardFailure>> {
        Some(Ok(GuardReply { verdict: v, reason: "r".into() }))
    }

    #[test]
    fn l1_failure_wins_over_any_l2_allow() {
        assert!(matches!(combine(false, Level::Low, ok(Verdict::Allow)), Outcome::Deny { .. }));
        assert!(matches!(combine(false, Level::High, ok(Verdict::Allow)), Outcome::Deny { .. }));
    }

    #[test]
    fn low_and_medium_need_only_l1() {
        assert_eq!(combine(true, Level::Low, None), Outcome::Allow);
        assert_eq!(combine(true, Level::Medium, None), Outcome::Allow);
    }

    #[test]
    fn high_fails_closed_without_a_guard_reply() {
        assert!(matches!(combine(true, Level::High, None), Outcome::Deny { .. }));
        let down = Some(Err(GuardFailure::Unavailable("timeout".into())));
        assert!(matches!(combine(true, Level::High, down), Outcome::Deny { .. }));
        assert!(matches!(combine(true, Level::High, Some(Err(GuardFailure::Unparseable))), Outcome::Deny { .. }));
    }

    #[test]
    fn high_follows_the_guard() {
        assert_eq!(combine(true, Level::High, ok(Verdict::Allow)), Outcome::Allow);
        assert!(matches!(combine(true, Level::High, ok(Verdict::Deny)), Outcome::Deny { .. }));
        assert!(matches!(combine(true, Level::High, ok(Verdict::Escalate)), Outcome::Park { .. }));
    }

    #[test]
    fn critical_always_parks_even_when_allowed() {
        assert!(matches!(combine(true, Level::Critical, ok(Verdict::Allow)), Outcome::Park { .. }));
        assert!(matches!(combine(true, Level::Critical, ok(Verdict::Deny)), Outcome::Deny { .. }));
    }

    #[test]
    fn reply_parsing_is_strict() {
        let good = "Here you go:\n```json\n{\"verdict\":\"deny\",\"reason\":\"PII not needed\"}\n```";
        assert_eq!(parse_reply(good).map(|r| r.verdict), Ok(Verdict::Deny));
        for bad in ["allow", "{\"verdict\":\"yes\",\"reason\":\"x\"}", "{\"verdict\":\"allow\",\"reason\":\"  \"}", "{\"verdict\":\"allow\"}", ""] {
            assert_eq!(parse_reply(bad), Err(GuardFailure::Unparseable), "{bad}");
        }
    }
}
