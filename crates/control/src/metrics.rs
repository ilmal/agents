//! Metrics: a small in-process registry that renders the Prometheus text
//! exposition format (0.0.4) by hand, so any scraper can be pointed at it.
//!
//! Every family is declared once in [`DEFS`] with its label names, and the
//! label *names* are a fixed vocabulary ([`LABEL_NAMES`]). Label *values* are
//! outcomes, reason codes, tiers, template ids and route templates: never an
//! agent id, a caller, a task, tool arguments or a token. Reason codes and
//! layers are `&'static str` at every call site, so a free-text judge answer
//! can't become a label by accident, and the registry caps the distinct
//! values per label as a last line of defence.
//!
//! The registry is a plain value held by the [`Store`], the one handle the
//! orchestrator, the API and the gateway all share. The
//! control plane and the gateway are separate processes and each exposes its
//! own registry.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use agents_core::audit;
use agents_core::guard::{GuardFailure, GuardReply, Verdict};
use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::store::{Status, Store};

/// `Content-Type` of the exposition format.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Most distinct values one label may take in one family; later ones are
/// folded into `other`.
const MAX_VALUES_PER_LABEL: usize = 64;
/// Longest label value kept.
const MAX_VALUE_LEN: usize = 64;
const OVERFLOW: &str = "other";

/// The only label names a family may use. Anything per-agent or per-caller
/// is deliberately absent.
pub const LABEL_NAMES: &[&str] = &[
    "service", "method", "route", "status", "template", "tier", "outcome", "layer", "reason", "check", "kind", "verdict", "decision",
    "level", "sensitivity", "source", "action", "result", "version", "phase",
];

/// Names that must never be a label: unbounded, or they would leak what one
/// agent or caller did to whoever reads the metrics.
pub const FORBIDDEN_LABEL_NAMES: &[&str] = &[
    "agent", "agent_id", "caller", "caller_id", "token", "task", "args", "arguments", "tool", "path", "url", "id", "user", "pod",
    "approval", "approval_id", "message", "error", "le",
];

/// Reason codes that are not an L1 check id.
pub mod reason {
    /// Nothing wrong.
    pub const OK: &str = "ok";
    /// The judge said no.
    pub const L2_DENY: &str = "l2-deny";
    /// The judge asked for a person.
    pub const L2_ESCALATE: &str = "l2-escalate";
    /// The judge was missing, slow or broken: fail closed.
    pub const L2_UNAVAILABLE: &str = "l2-unavailable";
    /// The judge's answer didn't parse: fail closed.
    pub const L2_UNPARSEABLE: &str = "l2-unparseable";
    /// Critical tier: a person decides even after an allow.
    pub const NEEDS_PERSON: &str = "critical-needs-person";
    /// A person approved.
    pub const APPROVED: &str = "approved";
    /// A person refused.
    pub const OPERATOR_DENIED: &str = "operator-denied";
    /// The template changed while the spawn was parked.
    pub const STALE_TEMPLATE: &str = "stale-template";
    /// L1 refused but no check was named.
    pub const L1_UNKNOWN: &str = "unspecified";
}

/// Phases of the scheduler's retry of a transport-denied spawn.
pub mod retry_phase {
    /// The first denial opened the retry window.
    pub const ARMED: &str = "armed";
    /// A later denial inside the same window.
    pub const STILL_DOWN: &str = "still-down";
    /// A re-attempt spawned the agent: the window closed with success.
    pub const OK: &str = "ok";
    /// A decision (judge verdict or L1 rule) ended the window early.
    pub const STOPPED: &str = "stopped";
    /// The window ran out: the scheduled run is lost for the day.
    pub const EXPIRED: &str = "expired";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Counter,
    Gauge,
    Histogram,
}

/// One metric family.
#[derive(Debug)]
pub struct Def {
    /// Family name.
    pub name: &'static str,
    /// `# HELP` text.
    pub help: &'static str,
    kind: Kind,
    /// Label names, in the order values are passed.
    pub labels: &'static [&'static str],
    buckets: &'static [f64],
}

const fn counter(name: &'static str, help: &'static str, labels: &'static [&'static str]) -> Def {
    Def { name, help, kind: Kind::Counter, labels, buckets: &[] }
}
const fn gauge(name: &'static str, help: &'static str, labels: &'static [&'static str]) -> Def {
    Def { name, help, kind: Kind::Gauge, labels, buckets: &[] }
}
const fn histogram(name: &'static str, help: &'static str, labels: &'static [&'static str], buckets: &'static [f64]) -> Def {
    Def { name, help, kind: Kind::Histogram, labels, buckets }
}

const HTTP_BUCKETS: &[f64] = &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];
const JUDGE_BUCKETS: &[f64] = &[0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 60.0];
const APPROVAL_BUCKETS: &[f64] = &[1.0, 5.0, 15.0, 60.0, 300.0, 900.0, 3600.0, 14_400.0, 86_400.0, 259_200.0];
const KILL_BUCKETS: &[f64] = &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];
const MODEL_BUCKETS: &[f64] = &[0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 60.0, 120.0, 300.0];

/// Every family this crate exports.
pub const DEFS: &[Def] = &[
    gauge("agents_build_info", "Build version; always 1.", &["service", "version"]),
    gauge("agents_process_start_time_seconds", "Unix time the process started.", &["service"]),
    counter("agents_http_requests_total", "HTTP requests by route template, method and status.", &["service", "method", "route", "status"]),
    histogram("agents_http_request_seconds", "HTTP request latency by route template.", &["service", "method", "route"], HTTP_BUCKETS),
    counter(
        "agents_spawn_decisions_total",
        "Spawn decisions by outcome (allowed, denied, parked), the layer that decided (l1, l2, approval) and a reason code.",
        &["outcome", "layer", "reason", "template", "tier"],
    ),
    counter("agents_l1_check_failures_total", "Failed L1 checks. One request can fail several.", &["check"]),
    counter("agents_launch_failures_total", "Allowed spawns whose pod could not be created.", &["reason"]),
    counter(
        "agents_schedule_retries_total",
        "Scheduled spawns re-attempted after a transport denial, by phase.",
        &["template", "phase"],
    ),
    counter("agents_guard_verdicts_total", "L2 judge verdicts.", &["kind", "verdict"]),
    counter(
        "agents_guard_failures_total",
        "L2 judge calls that produced no usable verdict; each one is a fail-closed denial.",
        &["kind", "reason"],
    ),
    histogram("agents_guard_seconds", "L2 judge latency, including calls that timed out or failed.", &["kind"], JUDGE_BUCKETS),
    histogram(
        "agents_approval_decision_seconds",
        "Time from a request being parked to a person's decision.",
        &["kind", "level", "decision"],
        APPROVAL_BUCKETS,
    ),
    gauge("agents_approvals_pending", "Parked items waiting for a person.", &["kind"]),
    gauge("agents_approval_oldest_pending_seconds", "Age of the oldest parked item.", &["kind"]),
    histogram("agents_kill_seconds", "Kill switch: time from the request to the pod deleted and the agent marked killed.", &["result"], KILL_BUCKETS),
    gauge("agents_by_status", "Agents by status.", &["status"]),
    gauge("agents_stalled_agents", "Running agents currently flagged as stalled.", &[]),
    counter("agents_stalls_total", "Stall alerts raised (no calls or heartbeats for the configured time).", &[]),
    counter("agents_reaper_actions_total", "Reaper actions: pod_stopped, reaped, reap_failed.", &["action"]),
    counter("agents_reaper_sweeps_total", "Reaper sweeps by result.", &["result"]),
    counter("agents_audit_writes_total", "Audit rows appended, by writing component and result.", &["source", "result"]),
    gauge("agents_audit_entries", "Rows in the audit log.", &[]),
    gauge("agents_audit_head_seq", "Sequence number of the newest audit row; entries should equal head_seq + 1.", &[]),
    gauge("agents_audit_verify_ok", "1 if the last hash-chain verification passed, 0 if it found a break.", &[]),
    gauge("agents_audit_verified_entries", "Rows the last verification covered.", &[]),
    gauge("agents_audit_verify_timestamp_seconds", "Unix time of the last verification.", &[]),
    gauge("agents_store_up", "1 if the database answered the scrape's queries.", &[]),
    counter("agents_gateway_llm_calls_total", "Model calls through the gateway.", &["template", "outcome"]),
    counter("agents_gateway_llm_tokens_total", "Model tokens charged.", &["template"]),
    histogram("agents_gateway_llm_seconds", "Model upstream latency.", &["outcome"], MODEL_BUCKETS),
    counter("agents_gateway_budget_exhausted_total", "Model calls refused because the agent's token budget was spent.", &["template"]),
    counter(
        "agents_gateway_tool_calls_total",
        "Tool calls by sensitivity, outcome (allowed, denied, parked, error) and deciding layer.",
        &["sensitivity", "outcome", "layer"],
    ),
    counter("agents_gateway_auth_failures_total", "Agent requests the gateway turned away at authentication.", &["reason"]),
];

#[derive(Debug, Clone)]
struct Hist {
    counts: Vec<u64>,
    sum: f64,
    count: u64,
}

#[derive(Debug, Clone)]
enum Value {
    Counter(u64),
    GaugeI(i64),
    GaugeF(f64),
    Hist(Hist),
}

impl Value {
    fn empty(def: &Def) -> Self {
        match def.kind {
            Kind::Counter => Self::Counter(0),
            Kind::Gauge => Self::GaugeI(0),
            Kind::Histogram => Self::Hist(Hist { counts: vec![0; def.buckets.len().saturating_add(1)], sum: 0.0, count: 0 }),
        }
    }
}

struct Family {
    def: &'static Def,
    seen: Vec<BTreeSet<String>>,
    series: BTreeMap<Vec<String>, Value>,
}

impl Family {
    /// The value a label would be stored under, without remembering it.
    fn resolve(&self, i: usize, raw: &str) -> String {
        let v: String = raw.chars().take(MAX_VALUE_LEN).collect();
        match self.seen.get(i) {
            Some(seen) if !seen.contains(&v) && seen.len() >= MAX_VALUES_PER_LABEL => OVERFLOW.to_owned(),
            _ => v,
        }
    }

    fn key(&mut self, values: &[&str]) -> Option<Vec<String>> {
        let key = self.lookup_key(values)?;
        for (seen, v) in self.seen.iter_mut().zip(&key) {
            if v != OVERFLOW {
                seen.insert(v.clone());
            }
        }
        Some(key)
    }

    fn lookup_key(&self, values: &[&str]) -> Option<Vec<String>> {
        if values.len() != self.def.labels.len() {
            return None;
        }
        Some(values.iter().enumerate().map(|(i, v)| self.resolve(i, v)).collect())
    }
}

/// The registry: families by name, behind one lock. Increments are short and
/// rare next to the database calls they sit beside.
pub struct Registry {
    families: Mutex<BTreeMap<&'static str, Family>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// A registry with every family in [`DEFS`] declared and empty.
    #[must_use]
    pub fn new() -> Self {
        let families = DEFS
            .iter()
            .map(|d| (d.name, Family { def: d, seen: vec![BTreeSet::new(); d.labels.len()], series: BTreeMap::new() }))
            .collect();
        Self { families: Mutex::new(families) }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<&'static str, Family>> {
        self.families.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `apply` on the series for these label values, creating it empty.
    /// An unknown family or a wrong number of values does nothing.
    fn with_series(&self, name: &str, values: &[&str], apply: impl FnOnce(&mut Value)) {
        let mut fams = self.lock();
        let Some(fam) = fams.get_mut(name) else { return };
        let Some(key) = fam.key(values) else { return };
        let def = fam.def;
        apply(fam.series.entry(key).or_insert_with(|| Value::empty(def)));
    }

    /// Declare a series at zero so it exists before its first event.
    pub fn touch(&self, name: &str, values: &[&str]) {
        self.with_series(name, values, |_| {});
    }

    /// Add `n` to a counter.
    pub fn add(&self, name: &str, values: &[&str], n: u64) {
        self.with_series(name, values, |v| {
            if let Value::Counter(c) = v {
                *c = c.saturating_add(n);
            }
        });
    }

    /// Set an integer gauge.
    pub fn set_int(&self, name: &str, values: &[&str], n: i64) {
        self.with_series(name, values, |v| *v = Value::GaugeI(n));
    }

    /// Set a fractional gauge.
    pub fn set_float(&self, name: &str, values: &[&str], x: f64) {
        self.with_series(name, values, |v| *v = Value::GaugeF(x));
    }

    /// Record a duration, in seconds, in a histogram.
    pub fn observe(&self, name: &str, values: &[&str], seconds: f64) {
        let seconds = if seconds.is_finite() && seconds > 0.0 { seconds } else { 0.0 };
        let mut fams = self.lock();
        let Some(fam) = fams.get_mut(name) else { return };
        let Some(key) = fam.key(values) else { return };
        let def = fam.def;
        if let Value::Hist(h) = fam.series.entry(key).or_insert_with(|| Value::empty(def)) {
            let slot = def.buckets.iter().position(|b| seconds <= *b).unwrap_or(def.buckets.len());
            if let Some(c) = h.counts.get_mut(slot) {
                *c = c.saturating_add(1);
            }
            h.sum += seconds;
            h.count = h.count.saturating_add(1);
        }
    }

    /// Current value of a counter, 0 if it was never touched.
    #[must_use]
    pub fn counter_value(&self, name: &str, values: &[&str]) -> u64 {
        self.read(name, values, |v| if let Value::Counter(c) = v { *c } else { 0 }).unwrap_or(0)
    }

    /// Observations in a histogram series, 0 if there are none.
    #[must_use]
    pub fn histogram_count(&self, name: &str, values: &[&str]) -> u64 {
        self.read(name, values, |v| if let Value::Hist(h) = v { h.count } else { 0 }).unwrap_or(0)
    }

    /// Number of series a family currently holds.
    #[must_use]
    pub fn series_count(&self, name: &str) -> usize {
        self.lock().get(name).map_or(0, |f| f.series.len())
    }

    fn read<R>(&self, name: &str, values: &[&str], f: impl FnOnce(&Value) -> R) -> Option<R> {
        let fams = self.lock();
        let fam = fams.get(name)?;
        let key = fam.lookup_key(values)?;
        fam.series.get(&key).map(f)
    }

    /// The whole registry in the text exposition format. Families with no
    /// series are left out.
    #[must_use]
    pub fn render(&self) -> String {
        let fams = self.lock();
        let mut out = String::new();
        for def in DEFS {
            let Some(fam) = fams.get(def.name).filter(|f| !f.series.is_empty()) else { continue };
            let kind = match def.kind {
                Kind::Counter => "counter",
                Kind::Gauge => "gauge",
                Kind::Histogram => "histogram",
            };
            let _ = writeln!(out, "# HELP {} {}", def.name, escape_help(def.help));
            let _ = writeln!(out, "# TYPE {} {kind}", def.name);
            for (values, v) in &fam.series {
                render_series(&mut out, def, values, v);
            }
        }
        out
    }
}

fn render_series(out: &mut String, def: &Def, values: &[String], v: &Value) {
    match v {
        Value::Counter(c) => {
            let _ = writeln!(out, "{}{} {c}", def.name, label_set(def.labels, values, None));
        }
        Value::GaugeI(n) => {
            let _ = writeln!(out, "{}{} {n}", def.name, label_set(def.labels, values, None));
        }
        Value::GaugeF(x) => {
            let _ = writeln!(out, "{}{} {}", def.name, label_set(def.labels, values, None), fmt_float(*x));
        }
        Value::Hist(h) => {
            let mut cumulative = 0_u64;
            for (bound, n) in def.buckets.iter().zip(&h.counts) {
                cumulative = cumulative.saturating_add(*n);
                let le = fmt_float(*bound);
                let _ = writeln!(out, "{}_bucket{} {cumulative}", def.name, label_set(def.labels, values, Some(&le)));
            }
            let _ = writeln!(out, "{}_bucket{} {}", def.name, label_set(def.labels, values, Some("+Inf")), h.count);
            let _ = writeln!(out, "{}_sum{} {}", def.name, label_set(def.labels, values, None), fmt_float(h.sum));
            let _ = writeln!(out, "{}_count{} {}", def.name, label_set(def.labels, values, None), h.count);
        }
    }
}

fn label_set(names: &[&str], values: &[String], le: Option<&str>) -> String {
    if names.is_empty() && le.is_none() {
        return String::new();
    }
    let mut pairs: Vec<String> = names.iter().zip(values).map(|(n, v)| format!("{n}=\"{}\"", escape_label(v))).collect();
    if let Some(le) = le {
        pairs.push(format!("le=\"{le}\""));
    }
    format!("{{{}}}", pairs.join(","))
}

fn escape_label(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn escape_help(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\n', "\\n")
}

fn fmt_float(x: f64) -> String {
    if x.is_nan() {
        "NaN".into()
    } else if x.is_infinite() {
        if x > 0.0 { "+Inf".into() } else { "-Inf".into() }
    } else {
        format!("{x}")
    }
}

/// Which judge call a measurement belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardKind {
    /// A spawn request.
    Spawn,
    /// A tool call.
    Tool,
}

impl GuardKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Spawn => "spawn",
            Self::Tool => "tool",
        }
    }
}

/// What a spawn decision was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Go ahead.
    Allowed,
    /// Refused.
    Denied,
    /// Waiting for a person.
    Parked,
}

impl Decision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Parked => "parked",
        }
    }
}

/// The layer that produced a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// Deterministic checks.
    L1,
    /// The semantic judge.
    L2,
    /// A person.
    Approval,
}

impl Layer {
    /// Label value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::L1 => "l1",
            Self::L2 => "l2",
            Self::Approval => "approval",
        }
    }
}

/// The reason code for what the judge returned. Free text from the judge
/// never reaches a label; only these codes do.
#[must_use]
pub fn classify_l2(r: &Result<GuardReply, GuardFailure>) -> &'static str {
    match r {
        Ok(GuardReply { verdict: Verdict::Allow, .. }) => reason::OK,
        Ok(GuardReply { verdict: Verdict::Deny, .. }) => reason::L2_DENY,
        Ok(GuardReply { verdict: Verdict::Escalate, .. }) => reason::L2_ESCALATE,
        Err(GuardFailure::Unavailable(_)) => reason::L2_UNAVAILABLE,
        Err(GuardFailure::Unparseable) => reason::L2_UNPARSEABLE,
    }
}

/// What the database says right now. Filled by [`Store::metrics_snapshot`].
#[derive(Debug, Clone, Default)]
pub struct StoreSnapshot {
    /// Agents per status value.
    pub agents_by_status: BTreeMap<String, i64>,
    /// Running agents flagged as stalled.
    pub stalled: i64,
    /// Open approvals per kind: how many, and the oldest one's age in seconds.
    pub pending: BTreeMap<String, (i64, f64)>,
    /// Rows in the audit log.
    pub audit_entries: i64,
    /// Newest audit `seq`, or -1 for an empty log.
    pub audit_head: i64,
}

/// One process's metrics.
pub struct Metrics {
    reg: Registry,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// An empty set of metrics with the series that should exist from the
    /// start (so a rate over them has a baseline) declared at zero.
    #[must_use]
    pub fn new() -> Self {
        let m = Self { reg: Registry::new() };
        for kind in ["spawn", "tool"] {
            for verdict in ["allow", "deny", "escalate"] {
                m.reg.touch("agents_guard_verdicts_total", &[kind, verdict]);
            }
            for why in ["timeout", "unavailable", "unparseable", "unconfigured"] {
                m.reg.touch("agents_guard_failures_total", &[kind, why]);
            }
        }
        for why in ["missing-token", "token-rejected", "not-an-agent", "unknown-agent", "not-running", "template-changed"] {
            m.reg.touch("agents_gateway_auth_failures_total", &[why]);
        }
        for action in ["pod_stopped", "reaped", "reap_failed"] {
            m.reg.touch("agents_reaper_actions_total", &[action]);
        }
        m.reg.touch("agents_stalls_total", &[]);
        m
    }

    /// The underlying registry, for reading values back.
    #[must_use]
    pub fn registry(&self) -> &Registry {
        &self.reg
    }

    /// The exposition text.
    #[must_use]
    pub fn render(&self) -> String {
        self.reg.render()
    }

    /// Name this process and stamp its start.
    pub fn set_process_info(&self, service: &'static str) {
        self.reg.set_int("agents_build_info", &[service, env!("CARGO_PKG_VERSION")], 1);
        self.reg.set_int("agents_process_start_time_seconds", &[service], OffsetDateTime::now_utc().unix_timestamp());
    }

    /// One finished HTTP request. `route` is a route template, never a path.
    pub fn http(&self, service: &'static str, method: &str, route: &str, status: u16, took: Duration) {
        let method = match method {
            "GET" => "GET",
            "POST" => "POST",
            "PUT" => "PUT",
            "DELETE" => "DELETE",
            "PATCH" => "PATCH",
            "HEAD" => "HEAD",
            "OPTIONS" => "OPTIONS",
            _ => "OTHER",
        };
        self.reg.add("agents_http_requests_total", &[service, method, route, &status.to_string()], 1);
        self.reg.observe("agents_http_request_seconds", &[service, method, route], took.as_secs_f64());
    }

    /// A request that matched no route: counted under one `unmatched` route, so
    /// scanners can't mint label values.
    pub fn http_unmatched(&self, service: &'static str, method: &str) {
        self.http(service, method, "unmatched", StatusCode::NOT_FOUND.as_u16(), Duration::ZERO);
    }

    /// A spawn decision. `template` and `tier` are `unknown` when the request
    /// named no registered template.
    pub fn spawn_decision(&self, d: Decision, layer: Layer, reason: &'static str, template: &str, tier: &str) {
        self.reg.add("agents_spawn_decisions_total", &[d.as_str(), layer.as_str(), reason, template, tier], 1);
    }

    /// An L1 check failed.
    pub fn l1_check_failed(&self, check: &'static str) {
        self.reg.add("agents_l1_check_failures_total", &[check], 1);
    }

    /// An allowed spawn whose pod could not be created.
    pub fn launch_failed(&self, why: &'static str) {
        self.reg.add("agents_launch_failures_total", &[why], 1);
    }

    /// A scheduler re-attempt of a transport-denied spawn reached one of its
    /// phases. `template` is config-derived, so its label value is bounded.
    pub fn schedule_retry(&self, template: &str, phase: &'static str) {
        self.reg.add("agents_schedule_retries_total", &[template, phase], 1);
    }

    /// A finished judge call: its verdict or why there was none, and how long it took.
    pub fn guard_call(&self, kind: GuardKind, result: Result<Verdict, &'static str>, took: Option<Duration>) {
        let k = kind.as_str();
        match result {
            Ok(v) => {
                let verdict = match v {
                    Verdict::Allow => "allow",
                    Verdict::Deny => "deny",
                    Verdict::Escalate => "escalate",
                };
                self.reg.add("agents_guard_verdicts_total", &[k, verdict], 1);
            }
            Err(why) => self.reg.add("agents_guard_failures_total", &[k, why], 1),
        }
        if let Some(t) = took {
            self.reg.observe("agents_guard_seconds", &[k], t.as_secs_f64());
        }
    }

    /// A person decided a parked item `waited_secs` after it was parked.
    pub fn approval_decided(&self, kind: &str, level: &str, approved: bool, waited_secs: f64) {
        let decision = if approved { "approved" } else { "denied" };
        self.reg.observe("agents_approval_decision_seconds", &[kind, level, decision], waited_secs);
    }

    /// A kill finished: `ok` once the objects are gone and the agent is marked.
    pub fn kill(&self, ok: bool, took: Duration) {
        self.reg.observe("agents_kill_seconds", &[if ok { "ok" } else { "delete_failed" }], took.as_secs_f64());
    }

    /// The reaper did something to an agent: `pod_stopped`, `reaped` or `reap_failed`.
    pub fn reaper_action(&self, action: &'static str) {
        self.reg.add("agents_reaper_actions_total", &[action], 1);
    }

    /// A reaper sweep finished.
    pub fn reaper_sweep(&self, ok: bool) {
        self.reg.add("agents_reaper_sweeps_total", &[if ok { "ok" } else { "error" }], 1);
    }

    /// An audit append, by writing component.
    pub fn audit_write(&self, source: &str, ok: bool) {
        self.reg.add("agents_audit_writes_total", &[source, if ok { "ok" } else { "error" }], 1);
    }

    /// A hash-chain verification finished over `entries` rows.
    pub fn audit_verified(&self, ok: bool, entries: usize) {
        self.reg.set_int("agents_audit_verify_ok", &[], i64::from(ok));
        self.reg.set_int("agents_audit_verified_entries", &[], i64::try_from(entries).unwrap_or(i64::MAX));
        self.reg.set_int("agents_audit_verify_timestamp_seconds", &[], OffsetDateTime::now_utc().unix_timestamp());
    }

    /// A stall alert was raised.
    pub fn stall(&self) {
        self.reg.add("agents_stalls_total", &[], 1);
    }

    /// A model call through the gateway finished (or was refused).
    pub fn llm_call(&self, template: &str, outcome: &'static str, took: Option<Duration>) {
        self.reg.add("agents_gateway_llm_calls_total", &[template, outcome], 1);
        if let Some(t) = took {
            self.reg.observe("agents_gateway_llm_seconds", &[outcome], t.as_secs_f64());
        }
    }

    /// Tokens charged for a model call.
    pub fn llm_tokens(&self, template: &str, tokens: i64) {
        self.reg.add("agents_gateway_llm_tokens_total", &[template], u64::try_from(tokens).unwrap_or(0));
    }

    /// A model call refused for lack of budget.
    pub fn budget_exhausted(&self, template: &str) {
        self.reg.add("agents_gateway_budget_exhausted_total", &[template], 1);
    }

    /// A tool call and what became of it. `sensitivity` is the tool's level in
    /// the agent's template, or `unknown`; never the tool's name.
    pub fn tool_call(&self, sensitivity: &str, outcome: &'static str, layer: &'static str) {
        self.reg.add("agents_gateway_tool_calls_total", &[sensitivity, outcome, layer], 1);
    }

    /// A request the gateway refused at authentication.
    pub fn auth_failure(&self, why: &'static str) {
        self.reg.add("agents_gateway_auth_failures_total", &[why], 1);
    }

    /// Publish what the database says. Statuses and approval kinds with
    /// nothing in them are written as zero so they don't go missing.
    pub fn apply_snapshot(&self, s: &StoreSnapshot) {
        for st in [Status::Parked, Status::Starting, Status::Running, Status::Done, Status::Failed, Status::Killed, Status::Denied] {
            self.reg.set_int("agents_by_status", &[st.as_str()], s.agents_by_status.get(st.as_str()).copied().unwrap_or(0));
        }
        self.reg.set_int("agents_stalled_agents", &[], s.stalled);
        for kind in ["spawn", "tool"] {
            let (n, age) = s.pending.get(kind).copied().unwrap_or((0, 0.0));
            self.reg.set_int("agents_approvals_pending", &[kind], n);
            self.reg.set_float("agents_approval_oldest_pending_seconds", &[kind], age);
        }
        self.reg.set_int("agents_audit_entries", &[], s.audit_entries);
        self.reg.set_int("agents_audit_head_seq", &[], s.audit_head);
        self.reg.set_int("agents_store_up", &[], 1);
    }

    /// The database didn't answer the scrape's queries.
    pub fn store_down(&self) {
        self.reg.set_int("agents_store_up", &[], 0);
    }
}

// ---------- audit verification ----------

/// Verify the whole audit chain now and record the result. `None` when the
/// log could not be read (the last-verified timestamp then stops moving,
/// which is what an alert on its age is for).
pub async fn verify_audit_once(store: &Store) -> Option<bool> {
    let entries = match store.audit_all().await {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "audit verification could not read the log");
            return None;
        }
    };
    let ok = audit::verify(&entries).is_ok();
    store.metrics().audit_verified(ok, entries.len());
    if !ok {
        tracing::error!(alert = "audit.chain_broken", "audit hash chain failed verification");
    }
    Some(ok)
}

/// Verify the chain every `every`, starting now.
pub async fn verify_audit_loop(store: Store, every: Duration) {
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        verify_audit_once(&store).await;
    }
}

// ---------- HTTP ----------

/// What the request-tracking middleware needs.
#[derive(Clone)]
pub struct HttpTracker {
    /// Where to record.
    pub metrics: Arc<Metrics>,
    /// `control` or `gateway`.
    pub service: &'static str,
}

/// Middleware for `Router::route_layer`: counts and times each request under
/// its route *template* (`/v1/agents/{id}`), never the concrete path.
pub async fn track_http(State(t): State<HttpTracker>, req: Request, next: Next) -> Response {
    let route = req.extensions().get::<MatchedPath>().map_or_else(|| "unmatched".to_owned(), |m| m.as_str().to_owned());
    let method = req.method().as_str().to_owned();
    let start = Instant::now();
    let res = next.run(req).await;
    t.metrics.http(t.service, &method, &route, res.status().as_u16(), start.elapsed());
    res
}

/// A response carrying exposition text.
#[must_use]
pub fn exposition(body: String) -> Response {
    ([(header::CONTENT_TYPE, CONTENT_TYPE)], body).into_response()
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Clone)]
struct Scrape {
    metrics: Arc<Metrics>,
    token_sha256: Arc<str>,
}

/// A router that serves only `GET /metrics`, for a listener no agent can
/// reach. It still needs the scrape token (its SHA-256 is configured, like a
/// caller's), so reaching the port is not enough.
pub fn scrape_router(metrics: Arc<Metrics>, token_sha256: &str) -> Router {
    Router::new()
        .route("/metrics", get(scrape))
        .with_state(Scrape { metrics, token_sha256: token_sha256.to_ascii_lowercase().into() })
}

async fn scrape(State(s): State<Scrape>, headers: HeaderMap) -> Response {
    let presented = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let ok = presented.is_some_and(|t| constant_eq(hex::encode(Sha256::digest(t.as_bytes())).as_bytes(), s.token_sha256.as_bytes()));
    if !ok {
        return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "scrape token required\n").into_response();
    }
    exposition(s.metrics.render())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        assert_eq!(escape_help("x\\y\nz"), "x\\\\y\\nz");
    }

    #[test]
    fn floats_render_the_way_prometheus_reads_them() {
        assert_eq!(fmt_float(1.0), "1");
        assert_eq!(fmt_float(0.005), "0.005");
        assert_eq!(fmt_float(f64::INFINITY), "+Inf");
        assert_eq!(fmt_float(f64::NEG_INFINITY), "-Inf");
        assert_eq!(fmt_float(f64::NAN), "NaN");
    }

    #[test]
    fn a_wrong_label_count_records_nothing() {
        let r = Registry::new();
        r.add("agents_spawn_decisions_total", &["allowed"], 1);
        r.add("no_such_family", &[], 1);
        assert_eq!(r.series_count("agents_spawn_decisions_total"), 0);
    }

    #[test]
    fn constant_eq_compares_whole_values() {
        assert!(constant_eq(b"abc", b"abc"));
        assert!(!constant_eq(b"abc", b"abd"));
        assert!(!constant_eq(b"abc", b"ab"));
    }
}
