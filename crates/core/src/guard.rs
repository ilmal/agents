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
        // Tagged as transport so the history window can tell "the judge was
        // down" from "the judge refused": only a real refusal is escalation.
        Some(Err(e)) => Outcome::Deny { reason: format!("L2: transport: {e} (fail closed)") },
        Some(Ok(r)) => match r.verdict {
            // The judge sometimes prefixes its own reason with "L2: "; strip
            // that so the denial does not read "L2: L2: ...".
            Verdict::Deny => Outcome::Deny { reason: format!("L2: {}", r.reason.trim_start_matches("L2: ")) },
            Verdict::Escalate => Outcome::Park { reason: format!("L2 escalated: {}", r.reason) },
            Verdict::Allow if level.needs_human() => Outcome::Park { reason: "critical: needs a person".into() },
            Verdict::Allow => Outcome::Allow,
        },
    }
}

/// What the fast classifier (System-1) concluded about one command.
///
/// It only ever decides between "definitely fine, skip the heavy judge" and
/// "ask the heavy judge". It cannot allow something the deterministic checks
/// refused, and it cannot park or deny: those stay with the deterministic
/// layer and the heavy judge, so the fast model can never be the only thing
/// between a risky command and its execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "lowercase")]
pub enum Classifier {
    /// Confident the command is routine: the heavy judge is not consulted.
    Clear,
    /// Not confident, or the command touches something sensitive: escalate to
    /// the heavy judge.
    Ask {
        /// Why it was escalated, logged verbatim.
        reason: String,
    },
}

/// Why the classifier produced no usable answer (unreachable, unparseable, or
/// below its confidence threshold): the heavy judge is consulted instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifierUncertain {
    /// The reason, for the audit trail.
    pub reason: String,
}

/// Where one tool call's approval decision stands, across the three layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "lowercase")]
pub enum Ladder {
    /// L1 allowed and the classifier cleared it: run without the heavy judge.
    Run,
    /// Everything before the heavy judge passed: the heavy judge decides.
    AskHeavy,
    /// L1 refused: nothing else is consulted.
    Deny {
        /// What failed.
        reason: String,
    },
}

/// Walk the deterministic, classifier and sensitive-path layers for one call.
///
/// The order is fixed and each layer can only make things stricter:
/// 1. a deterministic refusal ends it (nothing else is consulted);
/// 2. a deterministic **exact** match on a known-safe command runs it;
/// 3. the classifier may clear it only when `may_clear` — a command that
///    touches a database, a sensitive host or sensitive data can never be
///    cleared here, whatever the classifier says;
/// 4. anything else, and anything the classifier did not confidently clear,
///    goes to the heavy judge.
#[must_use]
pub fn decide(
    l1_passed: bool,
    deterministic_exact_safe: bool,
    may_clear: bool,
    classifier: Option<&Result<Classifier, ClassifierUncertain>>,
) -> LadderOutcome {
    if !l1_passed {
        return LadderOutcome::Deny { reason: "L1: deterministic check failed".into() };
    }
    if deterministic_exact_safe {
        return LadderOutcome::Run;
    }
    if may_clear
        && let Some(Ok(Classifier::Clear)) = classifier
    {
        return LadderOutcome::Run;
    }
    LadderOutcome::AskHeavy
}

/// The ladder's answer, kept separate from [`Outcome`] so the heavy judge's
/// result is still what decides anything that reaches it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "lowercase")]
pub enum LadderOutcome {
    /// Run without consulting the heavy judge.
    Run,
    /// Hand to the heavy judge (which may allow, deny or park).
    AskHeavy,
    /// Refused before any model was consulted.
    Deny {
        /// What failed.
        reason: String,
    },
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
mod ladder_tests {
    use super::*;

    #[allow(clippy::unnecessary_wraps)]
    fn clear() -> Result<Classifier, ClassifierUncertain> {
        Ok(Classifier::Clear)
    }

    #[allow(clippy::unnecessary_wraps)]
    fn ask() -> Result<Classifier, ClassifierUncertain> {
        Ok(Classifier::Ask { reason: "unusual".into() })
    }

    #[test]
    fn a_deterministic_refusal_ends_it_and_no_model_is_asked() {
        assert!(matches!(decide(false, true, true, Some(&clear())),
            LadderOutcome::Deny { .. }));
    }

    #[test]
    fn a_deterministic_exact_match_runs_without_either_model() {
        assert_eq!(decide(true, true, true, None), LadderOutcome::Run);
        // Even an escalatin classifier cannot loosen an exact match; it is a run either way.
        assert_eq!(decide(true, true, true, Some(&ask())), LadderOutcome::Run);
    }

    #[test]
    fn the_classifier_clears_routine_commands() {
        assert_eq!(decide(true, false, true, Some(&clear())), LadderOutcome::Run);
    }

    #[test]
    fn the_classifier_can_never_clear_a_sensitive_path() {
        // may_clear is false for a command touching a database, a sensitive
        // host or sensitive data: the heavy judge always sees it.
        assert_eq!(decide(true, false, false, Some(&clear())), LadderOutcome::AskHeavy);
    }

    #[test]
    fn an_unconfident_or_missing_classifier_goes_to_the_heavy_judge() {
        let timeout = Err(ClassifierUncertain { reason: "timeout".into() });
        for c in [Some(ask()), None, Some(timeout)] {
            assert_eq!(decide(true, false, true, c.as_ref()), LadderOutcome::AskHeavy);
        }
    }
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
