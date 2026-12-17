//! Follow-up chaining: an agent that finishes can ask for one more agent to
//! run, and the control plane starts it — through the same gates as any spawn.
//!
//! The request comes from the agent's own result, which is model output, so it
//! is treated as untrusted: the named template must be in the chainer caller's
//! allowlist (L1 refuses anything else), the spawn is judged by L2 like any
//! other, and agents the chainer itself started are never chained again, so a
//! chain cannot loop. Each chain is audited once; a crash between spawn and
//! audit would re-spawn on the next pass, which is the safe direction.

use std::sync::Arc;

use serde_json::json;
use time::OffsetDateTime;

use crate::config::CallerConfig;
use crate::orchestrator::Orchestrator;

/// A chain of the same template within this many minutes of an existing run is skipped.
const DUPLICATE_WINDOW_MINS: i64 = 30;


/// Spawn one follow-up. Returns the outcome string for the audit row.
pub async fn chain_one(
    orch: &Arc<Orchestrator>,
    caller: &CallerConfig,
    from_agent: &str,
    fu: &serde_json::Value,
) -> Result<String, String> {
    let template = fu
        .get("template")
        .and_then(serde_json::Value::as_str)
        .ok_or("follow_up has no template")?
        .to_owned();
    if orch
        .store
        .follow_up_chained(from_agent, &template)
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok("already chained".into());
    }
    // Skip a duplicate: the scheduler spawns crashloop-triage nightly anyway,
    // so a chain that fires around the same time would double the work.
    if orch
        .store
        .template_spawned_recently(&template, DUPLICATE_WINDOW_MINS)
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok("duplicate suppressed".into());
    }
    // The model writes `task` as a plain string; the spawn request needs a
    // payload object, so wrap it. An object passes through unchanged.
    let task = match fu.get("task") {
        Some(v) if v.is_object() => v.clone(),
        Some(v) => json!({ "task": v }),
        None => json!({ "task": format!("Follow-up to run {from_agent}, which reported findings that need a closer look.") }),
    };
    let req = agents_core::model::SpawnRequest {
        template_id: agents_core::ids::TemplateId::new(&template).map_err(|e| e.to_string())?,
        task_payload: task,
        deadline: None,
        callback_url: None,
        caller_identity: caller.identity(),
        requested_capabilities: vec![],
    };
    let spawned = match orch.spawn(caller, req).await {
        // A Denied result still writes an audit row — but as a refusal, so the
        // dedup does not mistake a failed chain for a completed one and skip
        // every retry.
        Ok(r) if matches!(r, crate::orchestrator::SpawnResult::Denied { .. }) => {
            let _ = orch
                .store
                .audit("control", Some(from_agent), "agent.follow_up_denied",
                       json!({ "template": template, "result": format!("{r:?}").chars().take(200).collect::<String>() }))
                .await;
            return Ok("denied by the gates".into());
        }
        Ok(r) => format!("{r:?}").chars().take(160).collect(),
        Err(e) => return Err(e.to_string()),
    };
    let _ = orch
        .store
        .audit(
            "control",
            Some(from_agent),
            "agent.follow_up",
            json!({ "template": template, "result": spawned }),
        )
        .await;
    Ok(spawned)
}

/// One pass: chain every pending follow-up. Returns how many were spawned.
pub async fn tick(orch: &Arc<Orchestrator>, caller: &CallerConfig) -> usize {
    let Ok(pending) = orch.store.pending_follow_ups(caller.id.as_str()).await else { return 0 };
    let mut n = 0;
    for (agent, fu) in pending {
        match chain_one(orch, caller, &agent, &fu).await {
            Ok(outcome) => {
                n += 1;
                tracing::info!(from_agent = %agent, outcome = %outcome, "follow-up spawned");
            }
            Err(e) => {
                let _ = orch
                    .store
                    .audit("control", Some(&agent), "agent.follow_up_failed", json!({ "error": e }))
                    .await;
            }
        }
    }
    let _ = OffsetDateTime::now_utc();
    n
}

