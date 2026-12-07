//! `agentsctl`: the operator command line for the agents platform.
//!
//! Everything the dashboard deliberately cannot do lives here — approving a
//! parked item above all, because approving grants access a gate refused and
//! that decision belongs to a person, not to an internet-facing page.
//!
//! Configuration comes from the environment, never from arguments, so a token
//! cannot leak into shell history or a process listing:
//!
//! - `AGENTS_URL`        base URL of the control plane (required)
//! - `AGENTS_TOKEN_FILE` file holding the bearer token (required)
//!
//! The token is read per run; the file is expected to be mode 600.

use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value, json};

/// The arguments after the command name.
struct Args(Vec<String>);

impl Args {
    fn at(&self, i: usize, cmd: &str) -> Result<String, String> {
        self.0.get(i).cloned().ok_or_else(|| format!("{cmd}: missing argument"))
    }

    /// Everything from `i` onward, joined — task text may contain spaces.
    fn text_from(&self, i: usize) -> String {
        self.0.get(i..).map_or_else(String::new, |w| w.join(" "))
    }
}

/// One HTTP call against the control plane.
struct Client {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl Client {
    fn from_env() -> Result<Self, String> {
        let base = std::env::var("AGENTS_URL").map_err(|_| "AGENTS_URL is not set".to_owned())?;
        let path = std::env::var("AGENTS_TOKEN_FILE")
            .map_err(|_| "AGENTS_TOKEN_FILE is not set".to_owned())?;
        let token = std::fs::read_to_string(&path)
            .map_err(|e| format!("reading {path}: {e}"))?
            .trim()
            .to_owned();
        if token.is_empty() {
            return Err(format!("{path} is empty"));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { base: base.trim_end_matches('/').to_owned(), token, http })
    }

    async fn get(&self, path: &str) -> Result<Value, String> {
        let r = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        Self::body(r).await
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value, String> {
        let r = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        Self::body(r).await
    }

    async fn body(r: reqwest::Response) -> Result<Value, String> {
        let status = r.status();
        let text = r.text().await.unwrap_or_default();
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        if status.is_success() { Ok(v) } else { Err(format!("{status}: {}", brief(&v))) }
    }
}

/// A one-line rendering of an error body.
fn brief(v: &Value) -> String {
    v.get("reason")
        .or_else(|| v.get("error"))
        .and_then(Value::as_str)
        .map_or_else(|| v.to_string(), str::to_owned)
}

fn text_of(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("?").to_owned()
}

fn usage() -> String {
    "agentsctl — operator commands for the agents platform

  agentsctl list                     agents, newest first
  agentsctl show <agent>             one agent: state, usage, result
  agentsctl transcript <agent>       everything that was said, in order
  agentsctl pending                  items waiting for a person
  agentsctl approve <approval>       approve one (grants what a gate refused)
  agentsctl deny <approval>          refuse one
  agentsctl kill <agent>             kill and revoke
  agentsctl say <agent> <text...>    send a follow-up to a running agent
  agentsctl end <agent>              ask an interactive agent to finish
  agentsctl spawn <template> <text>  start an agent
  agentsctl audit                    verify the hash chain and report the head
  agentsctl templates                what may be spawned

Configuration: AGENTS_URL, AGENTS_TOKEN_FILE (never a flag, so the token
stays out of shell history and process listings)."
        .to_owned()
}

/// Print one agent as a compact line.
fn print_agent(v: &Value) {
    let a = v.get("agent").unwrap_or(v);
    let usage = a.get("usage").cloned().unwrap_or(Value::Null);
    let n = |k: &str| usage.get(k).and_then(Value::as_i64).unwrap_or(0);
    println!(
        "{:<14} {:<8} {:<16} {:<14} {} llm / {} tool / {} tok{}",
        text_of(a, "id"),
        text_of(a, "status"),
        text_of(a, "template_id"),
        text_of(a, "caller"),
        n("llm_calls"),
        n("tool_calls"),
        n("llm_tokens"),
        if a.get("stalled").and_then(Value::as_bool).unwrap_or(false) { "  STALLED" } else { "" }
    );
}

/// The words inside a transcript row, whatever envelope it arrived in.
fn words(content: &Value) -> String {
    if let Some(s) = content.as_str() {
        return s.to_owned();
    }
    for key in ["content", "text", "answer"] {
        if let Some(s) = content.get(key).and_then(Value::as_str) {
            return s.to_owned();
        }
        if let Some(n) = content.get(key).and_then(Value::as_i64) {
            return n.to_string();
        }
    }
    content.to_string()
}

async fn cmd_templates(c: &Client) -> Result<(), String> {
    let v = c.get("/v1/templates").await?;
    for t in v.as_array().cloned().unwrap_or_default() {
        println!(
            "{:<16} v{}  {:<8} {}",
            text_of(&t, "id"),
            t.get("version").and_then(Value::as_u64).unwrap_or(0),
            text_of(&t, "tier"),
            text_of(&t, "purpose")
        );
    }
    Ok(())
}

async fn cmd_list(c: &Client) -> Result<(), String> {
    let v = c.get("/v1/agents").await?;
    let rows = v.as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        println!("no agents");
    }
    for a in &rows {
        print_agent(a);
    }
    Ok(())
}

async fn cmd_show(c: &Client, args: &Args) -> Result<(), String> {
    let v = c.get(&format!("/v1/agents/{}", args.at(0, "show")?)).await?;
    print_agent(&v);
    if let Some(r) = v.get("result").filter(|r| !r.is_null()) {
        println!("result: {r}");
    }
    if v.get("interactive").and_then(Value::as_bool).unwrap_or(false) {
        println!("interactive: takes follow-up messages (`agentsctl say`)");
    }
    Ok(())
}

async fn cmd_transcript(c: &Client, args: &Args) -> Result<(), String> {
    let v = c.get(&format!("/v1/agents/{}/messages?after=0&limit=500", args.at(0, "transcript")?)).await?;
    for m in v.get("messages").and_then(Value::as_array).cloned().unwrap_or_default() {
        let at = m.get("at").and_then(Value::as_str).unwrap_or("");
        let at = at.get(11..19).unwrap_or(at);
        println!(
            "[{at}] {:<12} {:<10} {}",
            text_of(&m, "kind"),
            text_of(&m, "role"),
            words(m.get("content").unwrap_or(&Value::Null))
        );
    }
    Ok(())
}

async fn cmd_pending(c: &Client) -> Result<(), String> {
    let v = c.get("/v1/approvals").await?;
    let mut any = false;
    for a in v.as_array().cloned().unwrap_or_default() {
        if !a.get("decision").unwrap_or(&Value::Null).is_null() {
            continue;
        }
        any = true;
        println!(
            "{:<4} {:<8} {:<14} {:<14} {}",
            a.get("id").and_then(Value::as_i64).unwrap_or_default(),
            text_of(&a, "level"),
            text_of(&a, "tool"),
            text_of(&a, "agent_id"),
            text_of(&a, "reason")
        );
    }
    if !any {
        println!("nothing waits on you");
    }
    Ok(())
}

async fn cmd_decide(c: &Client, args: &Args, approve: bool) -> Result<(), String> {
    let cmd = if approve { "approve" } else { "deny" };
    let v = c.post(&format!("/v1/approvals/{}", args.at(0, cmd)?), json!({ "approve": approve })).await?;
    println!("{}", brief(&v));
    Ok(())
}

async fn cmd_audit(c: &Client) -> Result<(), String> {
    let v = c.get("/v1/audit/verify").await?;
    let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(false);
    println!(
        "{}  {} entries, head {}",
        if ok { "chain OK" } else { "CHAIN BROKEN" },
        v.get("entries").and_then(Value::as_u64).unwrap_or(0),
        text_of(&v, "head")
    );
    if ok { Ok(()) } else { Err(brief(&v)) }
}

async fn dispatch(cmd: &str, c: &Client, args: &Args) -> Result<(), String> {
    match cmd {
        "templates" => cmd_templates(c).await,
        "list" => cmd_list(c).await,
        "show" => cmd_show(c, args).await,
        "transcript" => cmd_transcript(c, args).await,
        "pending" => cmd_pending(c).await,
        "approve" => cmd_decide(c, args, true).await,
        "deny" => cmd_decide(c, args, false).await,
        "audit" => cmd_audit(c).await,
        "kill" => {
            let v = c.post(&format!("/v1/agents/{}/kill", args.at(0, cmd)?), json!({})).await?;
            println!("{v}");
            Ok(())
        }
        "end" => {
            let v = c.post(&format!("/v1/agents/{}/end", args.at(0, cmd)?), json!({})).await?;
            println!("{v}");
            Ok(())
        }
        "say" => {
            let id = args.at(0, cmd)?;
            let text = args.text_from(1);
            if text.trim().is_empty() {
                return Err("say: nothing to send".to_owned());
            }
            let v = c.post(&format!("/v1/agents/{id}/messages"), json!({ "content": text })).await?;
            println!("{v}");
            Ok(())
        }
        "spawn" => {
            let tpl = args.at(0, cmd)?;
            let text = args.text_from(1);
            let v = c
                .post("/v1/spawn", json!({
                    "template_id": tpl,
                    "task_payload": { "question": text, "message": text }
                }))
                .await?;
            println!("{v}");
            Ok(())
        }
        _ => Err(usage()),
    }
}

async fn run() -> Result<(), String> {
    let all: Vec<String> = std::env::args().skip(1).collect();
    let cmd = all.first().cloned().ok_or_else(usage)?;
    let args = Args(all.into_iter().skip(1).collect());
    let c = Client::from_env()?;
    dispatch(&cmd, &c, &args).await
}

#[tokio::main]
async fn main() -> ExitCode {
    // A closed pipe (`| head`) is normal, not an error; don't panic on it.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let closed = info
            .payload()
            .downcast_ref::<String>()
            .is_some_and(|m| m.contains("Broken pipe"));
        if !closed {
            default_hook(info);
        }
    }));
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agentsctl: {e}");
            ExitCode::FAILURE
        }
    }
}
