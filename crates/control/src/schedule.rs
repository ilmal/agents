//! Scheduled agents: spawn a template on a schedule, as a dedicated caller.
//!
//! A schedule is config, not code: each entry names a template, a task and a
//! cron-like time. The spawn goes through the same L1, judge and audit path as
//! a person's spawn; the scheduler only decides *when*, never *whether*.
//!
//! Times are a small cron subset — `minute hour day-of-month month day-of-week`
//! with `*`, a number, a list `a,b`, a range `a-b`, or `*/n` — enough for "every
//! night at 02:10" without pulling a cron crate. A bad expression fails at
//! startup rather than at 02:00.

use std::sync::Arc;

use agents_core::ids::TemplateId;
use agents_core::model::SpawnRequest;
use serde::Deserialize;
use serde_json::json;

use crate::config::CallerConfig;
use crate::metrics::retry_phase;
use crate::orchestrator::{Orchestrator, SpawnResult};

/// One scheduled agent.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    /// The template to spawn.
    pub template: TemplateId,
    /// The task payload handed to it.
    pub task: serde_json::Value,
    /// `min hour dom mon dow`, cron subset (see the module docs).
    pub cron: String,
}

/// A parsed schedule, ready to test against a time.
pub struct Parsed {
    minute: Field,
    hour: Field,
    dom: Field,
    month: Field,
    dow: Field,
}

/// One cron field: the set of values it admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    values: Vec<u32>,
    wildcard: bool,
}

impl Field {
    fn parse(spec: &str, lo: u32, hi: u32) -> Result<Self, String> {
        let mut values = Vec::new();
        let mut wildcard = false;
        for part in spec.split(',') {
            let (range, step) = match part.split_once('/') {
                Some((r, s)) => {
                    let step: u32 = s.parse().map_err(|_| format!("bad step in {spec:?}"))?;
                    if step == 0 {
                        return Err(format!("zero step in {spec:?}"));
                    }
                    (r, step)
                }
                None => (part, 1),
            };
            let (start, end) = if range == "*" {
                wildcard = true;
                (lo, hi)
            } else if let Some((a, b)) = range.split_once('-') {
                (a.parse().map_err(|_| format!("bad range in {spec:?}"))?, b.parse().map_err(|_| format!("bad range in {spec:?}"))?)
            } else {
                let v: u32 = range.parse().map_err(|_| format!("bad value in {spec:?}"))?;
                (v, v)
            };
            if start < lo || end > hi || start > end {
                return Err(format!("{spec:?} is outside {lo}-{hi}"));
            }
            let mut v = start;
            while v <= end {
                values.push(v);
                v += step;
            }
        }
        values.sort_unstable();
        values.dedup();
        Ok(Self { values, wildcard })
    }

    fn matches(&self, v: u32) -> bool {
        self.values.binary_search(&v).is_ok()
    }
}

impl Parsed {
    /// Parse `min hour dom mon dow`.
    pub fn parse(cron: &str) -> Result<Self, String> {
        let f: Vec<&str> = cron.split_whitespace().collect();
        let [minute, hour, dom, month, dow] = f.as_slice() else {
            return Err(format!("cron {cron:?} must have five fields, got {}", f.len()));
        };
        Ok(Self {
            minute: Field::parse(minute, 0, 59)?,
            hour: Field::parse(hour, 0, 23)?,
            dom: Field::parse(dom, 1, 31)?,
            month: Field::parse(month, 1, 12)?,
            // 0 and 7 both mean Sunday.
            dow: Field::parse(&dow.replace('7', "0"), 0, 6)?,
        })
    }

    /// Whether this schedule fires at `(minute, hour, day, month, weekday)`.
    /// Weekday is 0=Sunday. If day-of-month and day-of-week are both restricted,
    /// either may match (the usual cron rule).
    #[must_use]
    pub fn fires(&self, minute: u32, hour: u32, dom: u32, month: u32, dow: u32) -> bool {
        if !(self.minute.matches(minute) && self.hour.matches(hour) && self.month.matches(month)) {
            return false;
        }
        match (self.dom.wildcard, self.dow.wildcard) {
            (true, true) => true,
            (false, true) => self.dom.matches(dom),
            (true, false) => self.dow.matches(dow),
            (false, false) => self.dom.matches(dom) || self.dow.matches(dow),
        }
    }
}

/// A schedule with its parsed time and the caller to spawn as.
pub struct Entry {
    schedule: Schedule,
    parsed: Parsed,
}

/// Retry state for an entry whose scheduled spawn was refused only because the
/// judge was unreachable. A judge refusal is a decision and is never retried;
/// a transport failure is infrastructure, and the model upstream's own
/// rate-limiter cools down for up to 30 minutes before answering again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retry {
    /// Earliest next re-attempt.
    next_at: time::OffsetDateTime,
    /// Give up at this time; the scheduled run is then lost for the day.
    until: time::OffsetDateTime,
}

/// How often a transport-failed schedule re-attempts.
const RETRY_EVERY: time::Duration = time::Duration::minutes(5);
/// How long it keeps trying. One window covers one 30-minute upstream
/// cooldown; the window is never extended, so a dead upstream cannot wedge
/// the scheduler into spawning yesterday's batch.
const RETRY_WINDOW: time::Duration = time::Duration::minutes(60);

/// The fail-closed denial that `combine` writes when the judge could not be
/// reached — deliberately tagged `transport` so it stays distinguishable from
/// a judge's own refusal (see `crate::store`'s history window, which excludes
/// these same rows from what the judge is shown).
fn is_transport_deny(reason: &str) -> bool {
    reason.starts_with("L2: transport:")
}

/// Parse every schedule up front; a bad one is an error now, not at 02:00.
pub fn parse_all(schedules: &[Schedule]) -> Result<Vec<Entry>, String> {
    schedules
        .iter()
        .map(|s| {
            let parsed = Parsed::parse(&s.cron).map_err(|e| format!("template {}: {e}", s.template))?;
            Ok(Entry { schedule: s.clone(), parsed })
        })
        .collect()
}

impl Entry {
    /// The task payload this entry asks for.
    #[must_use]
    pub fn task(&self) -> &serde_json::Value {
        &self.schedule.task
    }

    /// The template it spawns.
    #[must_use]
    pub fn template(&self) -> &TemplateId {
        &self.schedule.template
    }
}

/// Run one scheduler tick at `when`: spawn every entry that fires this minute
/// and has not already fired in it, plus any entry waiting out a judge outage.
/// Returns how many spawns were attempted.
pub async fn tick(
    orch: &Arc<Orchestrator>,
    caller: &CallerConfig,
    entries: &mut [Entry],
    when: time::OffsetDateTime,
    last: &mut [Option<time::OffsetDateTime>],
    retry: &mut [Option<Retry>],
) -> usize {
    let minute_floor = when.replace_second(0).unwrap_or(when).replace_nanosecond(0).unwrap_or(when);
    let (minute, hour) = (u32::from(when.minute()), hour_of(when));
    let dom = u32::from(when.day());
    let month = u32::from(u8::from(when.month()));
    let dow = u32::from(when.weekday().number_days_from_sunday());
    let metrics = orch.store.metrics();
    let mut spawned = 0;
    for (i, e) in entries.iter().enumerate() {
        // An expired window means the nightly run is lost: say so once and
        // stand down, so yesterday's state never leaks into today's fire.
        if let Some(slot) = retry.get_mut(i)
            && let Some(r) = *slot
            && when > r.until
        {
            *slot = None;
            let _ = orch
                .store
                .audit("control", None, "schedule.retry_stopped", json!({ "template": e.schedule.template, "reason": format!("retry window expired at {}", r.until) }))
                .await;
            metrics.schedule_retry(e.schedule.template.as_str(), retry_phase::EXPIRED);
        }
        let fires_now = e.parsed.fires(minute, hour, dom, month, dow) && last.get(i).copied().flatten() != Some(minute_floor);
        let retrying = matches!(retry.get(i), Some(Some(r)) if when >= r.next_at && when <= r.until);
        if !fires_now && !retrying {
            continue;
        }
        if fires_now
            && let Some(slot) = last.get_mut(i)
        {
            *slot = Some(minute_floor);
        }
        // Skip when this template already ran in the last half hour — typically
        // a chain from another agent (fleet-status chaining crashloop-triage
        // ten minutes before the scheduler would run it again). On a retry that
        // skip also means the nightly run happened another way: stand down.
        if let Ok(true) = orch.store.template_spawned_recently(e.schedule.template.as_str(), 30).await {
            let _ = orch.store.audit("control", None, "schedule.skip", json!({ "template": e.schedule.template, "reason": "template ran in the last 30 minutes" })).await;
            if retrying {
                if let Some(slot) = retry.get_mut(i) {
                    *slot = None;
                }
                let _ = orch.store.audit("control", None, "schedule.retry_stopped", json!({ "template": e.schedule.template, "reason": "template ran in the last 30 minutes" })).await;
                metrics.schedule_retry(e.schedule.template.as_str(), retry_phase::STOPPED);
            }
            continue;
        }
        let req = SpawnRequest {
            template_id: e.schedule.template.clone(),
            task_payload: e.schedule.task.clone(),
            deadline: None,
            callback_url: None,
            caller_identity: caller.identity(),
            requested_capabilities: vec![],
        };
        match orch.spawn(caller, req).await {
            Ok(r) => {
                let was_retried = retry.get(i).copied().flatten().is_some();
                if let SpawnResult::Denied { reason, .. } = &r {
                    if is_transport_deny(reason) {
                        // The judge was down, not against it: keep the window
                        // the first failure opened, never extend it.
                        let until = retry
                            .get(i)
                            .copied()
                            .flatten()
                            .filter(|st| st.until > when)
                            .map_or(when + RETRY_WINDOW, |st| st.until);
                        let phase = if was_retried { "still down" } else { "armed" };
                        metrics.schedule_retry(e.schedule.template.as_str(), if was_retried { retry_phase::STILL_DOWN } else { retry_phase::ARMED });
                        if let Some(slot) = retry.get_mut(i) {
                            *slot = Some(Retry { next_at: when + RETRY_EVERY, until });
                        }
                        let _ = orch
                            .store
                            .audit("control", None, "schedule.retry", json!({ "template": e.schedule.template, "phase": phase, "until": until.to_string(), "reason": reason }))
                            .await;
                        continue;
                    }
                    // A rule or the judge itself refused: a decision, so a
                    // pending retry ends here.
                    if was_retried {
                        if let Some(slot) = retry.get_mut(i) {
                            *slot = None;
                        }
                        let _ = orch.store.audit("control", None, "schedule.retry_stopped", json!({ "template": e.schedule.template, "reason": reason })).await;
                        metrics.schedule_retry(e.schedule.template.as_str(), retry_phase::STOPPED);
                    }
                } else {
                    spawned += 1;
                    if was_retried {
                        if let Some(slot) = retry.get_mut(i) {
                            *slot = None;
                        }
                        let _ = orch.store.audit("control", None, "schedule.retry_ok", json!({ "template": e.schedule.template })).await;
                        metrics.schedule_retry(e.schedule.template.as_str(), retry_phase::OK);
                    }
                }
                let _ = orch.store.audit("control", None, "schedule.spawn", json!({ "template": e.schedule.template, "result": format!("{r:?}").chars().take(120).collect::<String>() })).await;
            }
            Err(err) => {
                let _ = orch.store.audit("control", None, "schedule.error", json!({ "template": e.schedule.template, "error": err.to_string() })).await;
            }
        }
    }
    spawned
}

fn hour_of(t: time::OffsetDateTime) -> u32 {
    u32::from(t.hour())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, missing_docs)]
mod tests {
    use super::*;
    fn at(s: &str) -> time::OffsetDateTime {
        time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
    }

    fn parts(t: time::OffsetDateTime) -> (u32, u32, u32, u32, u32) {
        (u32::from(t.minute()), u32::from(t.hour()), u32::from(t.day()), u32::from(u8::from(t.month())), u32::from(t.weekday().number_days_from_sunday()))
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn a_nightly_time_fires_only_then() {
        let p = Parsed::parse("10 2 * * *").unwrap();
        let (m, h, d, mo, w) = parts(at("2026-12-11T02:10:00Z"));
        assert!(p.fires(m, h, d, mo, w));
        let (m, h, d, mo, w) = parts(at("2026-12-11T02:11:00Z"));
        assert!(!p.fires(m, h, d, mo, w));
    }

    #[test]
    fn steps_lists_and_weekdays_parse() {
        assert!(Parsed::parse("*/15 * * * *").is_ok());
        assert!(Parsed::parse("0 1,13 * * *").is_ok());
        assert!(Parsed::parse("0 9 * * 1-5").is_ok());
        // Sunday as 7 is accepted.
        assert!(Parsed::parse("0 9 * * 7").unwrap().fires(0, 9, 1, 1, 0));
    }

    #[test]
    fn a_bad_expression_fails_at_parse_time() {
        for bad in ["* * * *", "60 * * * *", "* 24 * * *", "*/0 * * * *", "x * * * *"] {
            assert!(Parsed::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_transport_denials_are_retried() {
        assert!(is_transport_deny("L2: transport: guard unavailable: HTTP 502 Bad Gateway (fail closed)"));
        assert!(is_transport_deny("L2: transport: guard unavailable: HTTP 503 Service Unavailable (fail closed)"));
        // An unparseable reply carries the same tag in `combine` (no usable
        // verdict either way), so it is retried too — never a semantic refusal.
        assert!(is_transport_deny("L2: transport: unparseable guard reply (fail closed)"));
        // A judge verdict and an L1 rule are decisions, never retried.
        // Measured 2026-12-31/2027-01-01: eight nightly spawns were lost for
        // good when the model upstream rate-limited the judge — the same tag
        // the history window already uses to separate "judge was down" from
        // "judge refused".
        assert!(!is_transport_deny("L2: the ask is off-policy"));
        assert!(!is_transport_deny("L1: task-text"));
        assert!(!is_transport_deny("L1: concurrency-limit"));
    }

    #[test]
    fn a_restricted_dom_or_dow_uses_either() {
        // "the 15th, or any Monday"
        let p = Parsed::parse("0 3 15 * 1").unwrap();
        // Monday the 9th: dow matches
        let (_, _, d, mo, _w) = parts(at("2026-12-07T03:00:00Z"));
        assert!(p.fires(0, 3, d, mo, 1));
        // The 15th (a Tuesday): dom matches
        assert!(p.fires(0, 3, 15, 12, 2));
        // The 16th, a Wednesday: neither
        assert!(!p.fires(0, 3, 16, 12, 3));
    }

}
