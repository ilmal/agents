<p align="center">
  <img src="site/logo.svg" width="88" height="88" alt="agents logo">
</p>

<h1 align="center">agents</h1>

<p align="center">
  <b>Claude agents that can't reach past their job.</b><br>
  Each agent runs in a throwaway Kubernetes pod with only what its template grants.<br>
  Every spawn, and every risky tool call, is checked twice before it runs.
</p>

<p align="center">
  <a href="https://agents.ilmal.se"><b>Read the write-up →</b></a>
  &nbsp;·&nbsp;
  <a href="#quick-start">Quick start</a>
  &nbsp;·&nbsp;
  <a href="#how-it-works">How it works</a>
  &nbsp;·&nbsp;
  <a href="#status">Status</a>
</p>

<p align="center">
  <img alt="Rust" src="https://img.shields.io/badge/rust-2024-dea584?logo=rust&logoColor=white">
  <img alt="Kubernetes" src="https://img.shields.io/badge/kubernetes-1.32-326ce5?logo=kubernetes&logoColor=white">
  <img alt="Postgres" src="https://img.shields.io/badge/postgres-16-336791?logo=postgresql&logoColor=white">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue">
  <img alt="Status: early" src="https://img.shields.io/badge/status-early-orange">
</p>

---

## The rule

> **A compromised agent can reach exactly what it was granted at spawn time, and nothing more.**
> The model is not a security boundary.

An agent that reads web pages can be told what to do by a web page. An agent
holding a database password can be talked into using it for something else.
Prompts don't hold that line, so this project builds the box around the agent
instead: templates, a deterministic policy, a separate judge model, and pods
that start with almost nothing.

## How it works

```mermaid
flowchart LR
    subgraph doors[Callers]
        UI[Operator]
        MCP[MCP integration]
    end
    subgraph cp[Control plane · trusted · runs no agent code]
        L1[L1 policy<br/>deterministic Rust]
        L2[L2 judge<br/>separate model]
        ORCH[Orchestrator]
        GW[Tool gateway]
        AUD[(Audit log<br/>hash chain)]
    end
    subgraph ep[Execution plane · untrusted · disposable]
        P1[agent pod]
        P2[agent pod]
    end
    UI --> L1
    MCP --> L1
    L1 --> L2 --> ORCH --> P1 & P2
    P1 -- every model / tool call --> GW
    P2 --> GW
    GW --> L1
    L1 -.-> AUD
    L2 -.-> AUD
    ORCH -.-> AUD
```

1. **A spawn request comes in.** Who is asking comes from the bearer token,
   never from the request body. Operators and MCP integrations become the same
   `SpawnRequest`.
2. **L1, deterministic.** Pure, unit-tested Rust runs every check and records
   every reason: the template exists and is in the caller's allowlist, its tier
   is within the caller's scope, requested capabilities are grantable, code
   execution has a sandbox, the payload is bounded, callbacks are https to
   allowed hosts, rate and concurrency limits hold.
3. **L2, semantic.** A separate judge model reads the request
   and the caller's recent requests with a fixed, public prompt. Everything
   from the caller is passed as data. It answers allow, deny or escalate. If
   it is missing, slow or unparseable, the answer is **deny**.
4. **Critical templates wait for a person**, even when both layers allow.
5. **The pod starts nearly empty** (see below) and talks only to the tool
   gateway, which holds the real credentials and checks each risky call the
   same way.
6. **Everything lands in the audit log**: append-only, hash-chained, verifiable.

## What an agent pod gets

| | |
|---|---|
| Identity | Its own ServiceAccount, no Kubernetes API token mounted, **no Role or RoleBinding ever** |
| Network | Default-deny NetworkPolicy; egress to DNS and the tool gateway only |
| Process | Restricted profile: non-root, read-only root filesystem, all capabilities dropped, seccomp `RuntimeDefault`, `restartPolicy: Never` |
| Credential | One projected token, valid only at the gateway (audience-bound, short-lived, rotated by the kubelet). Deleting the pod voids it |
| Secrets | None. Model and tool credentials stay in the gateway |
| Code execution | A separate grant that requires a sandboxed `RuntimeClass` (gVisor). No sandbox in the cluster: refused |
| Lifetime | Runs are never cut short automatically. Stalls raise alerts; a person pulls the kill switch |

Because the control plane never creates Roles, it never needs the right to
grant rights. In the cluster, Pod Security Admission (`restricted`) and a
ResourceQuota back up what the code enforces.

## Templates are the only source of permissions

A versioned YAML file sets the tier, image, runtime, skills, egress and tools.
A spawn request can't ask for anything the template doesn't list, and an
invalid template stops the control plane from starting.

```yaml
id: docs-summarizer
version: 1
tier: medium
purpose: Summarize an internal document and post the summary as a comment
image: registry.example/agents/runner:0.1.0
runtime: { kind: standard }
skills: [summarize]
egress: [llm-api, tool-gateway]
tools:
  - { name: read-doc, sensitivity: low }
  - { name: post-comment, sensitivity: medium }
```

More in [`examples/templates/`](examples/templates), including a critical
template that always waits for a person and one that may run code only in a
sandbox.

| Tier | Spawn | Tool calls |
|---|---|---|
| low / medium | L1 + L2 | L1, logged |
| high | L1 + L2 | L1 + L2 |
| critical | L1 + L2 + a person | L1 + L2 + a person |

## The audit log

Every decision is a row whose hash covers the previous row's hash. The app's
database role can `INSERT` but not `UPDATE`, `DELETE` or `TRUNCATE`
([`deploy/roles.sql`](deploy/roles.sql)). `GET /v1/audit/verify` re-hashes the
chain and names the first row that was changed. Its known limit: removing rows
from the end can't be detected from the chain alone, so keep an off-site copy
of the head hash.

## Quick start

You need Rust (2024 edition) and, for the end-to-end tests, Docker.

```sh
git clone https://github.com/ilmal/agents && cd agents
cargo test                                   # core policy, renderer, audit, site

# end-to-end against a real Postgres
docker run -d --rm --name pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55439:5432 postgres:16-alpine
AGENTS_TEST_PG=postgres://postgres:test@127.0.0.1:55439/postgres cargo test

# images
docker build --target control -t agents-control .   # also runs `migrate`
docker build --target gateway -t agents-gateway .
docker build --target runner  -t agents-runner  .   # what runs inside an agent pod
docker build --target site    -t agents-site    .
docker build --target mcp     -t agents-mcp     .   # the MCP door
```

Start from [`examples/control.yaml`](examples/control.yaml) and
[`examples/gateway.yaml`](examples/gateway.yaml) for config. The schema is
applied by the database owner (`agents-control migrate`), then
[`deploy/roles.sql`](deploy/roles.sql) grants the app role what it needs; the
app refuses to start on an unmigrated database. Set
`spawner: dry-run` to see the Kubernetes objects each spawn would create
without touching a cluster. Real configs, templates and tokens stay private:
keep them in your cluster, not in a fork of this repo.

## API

All routes except `/healthz` need `Authorization: Bearer <token>`.

| Route | |
|---|---|
| `POST /v1/spawn` | `{template_id, task_payload, callback_url?, requested_capabilities?}` → spawned, parked or denied |
| `GET /v1/agents`, `GET /v1/agents/{id}` | Your agents (operators and `read:all`: all), with usage (model calls and tokens, tool calls and denies) and their audit trail |
| `POST /v1/agents/{id}/kill` | Delete the pod, void its token |
| `GET /v1/approvals`, `POST /v1/approvals/{id}` | Parked items; `{approve: bool}` |
| `GET /v1/audit`, `GET /v1/audit/verify` | Operators only |
| `GET /v1/templates` | Templates you may spawn |

The tool gateway serves the agents. They authenticate with their projected
token, which the gateway checks with a Kubernetes TokenReview (audience, the
agent's ServiceAccount and pod) and against the agent's status on every call,
so a kill takes effect immediately.

| Gateway route | |
|---|---|
| `GET /v1/task` | The task payload, purpose and tool list. The task is never in the pod spec |
| `POST /v1/llm` | A model call. The gateway adds the key, allowlists fields and models, caps `max_tokens`, and charges the agent's token budget (exhausted: `429` and an alert, never a kill) |
| `POST /v1/tools/{name}` | `{arguments, approval_id?}`. Only tools in the template with a configured backend. Low and medium: L1; high: L1 + L2; critical: parked for a person, then usable once with the exact approved arguments |
| `GET /v1/approvals/{id}` | Whether a parked call was decided |
| `POST /v1/heartbeat`, `POST /v1/result` | Liveness, and the final result (once). A finished agent's pod, ServiceAccount and NetworkPolicy are deleted ten minutes later; its row and audit trail stay |

## Metrics

Both processes keep an in-process registry and render the Prometheus text
exposition format (`text/plain; version=0.0.4`) by hand. There is no agent,
no Prometheus server and no scrape loop in this project: point any scraper at
the endpoints. The control plane and the gateway are separate processes with
separate registries, so scrape both.

| Endpoint | Reaches | Auth |
|---|---|---|
| `GET /metrics` on the control API | the control API's own port | a bearer token with `read:all`; MCP callers are refused whatever they hold |
| `GET /metrics` on the gateway's metrics listener | only when `metrics:` is set in the gateway config, and never on `bind` | its own scrape token (`sha256` in the config). An agent's projected token is a wrong token there |

The gateway's metrics listener must be on a port agent pods' egress does not
allow: the gateway `Service` is reachable from `agents-exec`, so an agent that
could read those counters would learn what other agents do. Give it its own
port, allow it only from the scraper's namespace, and keep the config's
`metrics.bind` different from `bind` (the gateway refuses to start otherwise).

The database-backed series (agents by status, pending approvals, audit size)
are computed when the control plane renders a scrape, so `agents_store_up`
says whether that succeeded.

### Families

Low-cardinality labels only: template id, tier, outcome, reason code, layer,
route *template*, status, sensitivity, kind. Never an agent id, a caller, a
task, tool arguments or a token; the registry folds values past 64 per label
into `other` as a last line of defence.

| Metric | Type | Labels | |
|---|---|---|---|
| `agents_build_info` | gauge | `service`, `version` | Always 1 |
| `agents_process_start_time_seconds` | gauge | `service` | |
| `agents_http_requests_total` | counter | `service`, `method`, `route`, `status` | `route` is the template (`/v1/agents/{id}`), or `unmatched` |
| `agents_http_request_seconds` | histogram | `service`, `method`, `route` | |
| `agents_spawn_decisions_total` | counter | `outcome`, `layer`, `reason`, `template`, `tier` | `outcome`: allowed, denied, parked. `layer`: l1, l2, approval. `reason`: a fixed code (`template-exists`, `l2-deny`, `critical-needs-person`, `operator-denied`, …) |
| `agents_l1_check_failures_total` | counter | `check` | One request can fail several |
| `agents_launch_failures_total` | counter | `reason` | Allowed but the pod could not be made |
| `agents_guard_verdicts_total` | counter | `kind`, `verdict` | `kind`: spawn, tool |
| `agents_guard_failures_total` | counter | `kind`, `reason` | `reason`: timeout, unavailable, unparseable, unconfigured; each is a fail-closed denial |
| `agents_guard_seconds` | histogram | `kind` | L2 judge latency, failures included |
| `agents_approval_decision_seconds` | histogram | `kind`, `level`, `decision` | Park → decision. The approval-latency series |
| `agents_approvals_pending` | gauge | `kind` | |
| `agents_approval_oldest_pending_seconds` | gauge | `kind` | |
| `agents_kill_seconds` | histogram | `result` | Kill-switch time: request → objects gone and agent marked |
| `agents_by_status` | gauge | `status` | From the database on each scrape |
| `agents_stalled_agents` | gauge | | Running agents currently flagged stalled |
| `agents_stalls_total` | counter | | Stall alerts raised |
| `agents_reaper_actions_total` | counter | `action` | pod_stopped, reaped, reap_failed |
| `agents_reaper_sweeps_total` | counter | `result` | |
| `agents_audit_writes_total` | counter | `source`, `result` | Audit rows appended |
| `agents_audit_entries` | gauge | | Rows in the audit log; audit completeness |
| `agents_audit_head_seq` | gauge | | Newest `seq`; `entries` should equal `head_seq + 1` |
| `agents_audit_verify_ok` | gauge | | 1 if the last chain verification passed |
| `agents_audit_verified_entries` | gauge | | Rows that verification covered |
| `agents_audit_verify_timestamp_seconds` | gauge | | Alert on its age: a stale value means verification stopped |
| `agents_store_up` | gauge | | 1 if the scrape's database queries answered |
| `agents_gateway_llm_calls_total` | counter | `template`, `outcome` | ok, error, refused, budget_exhausted |
| `agents_gateway_llm_tokens_total` | counter | `template` | |
| `agents_gateway_llm_seconds` | histogram | `outcome` | Upstream latency |
| `agents_gateway_budget_exhausted_total` | counter | `template` | |
| `agents_gateway_tool_calls_total` | counter | `sensitivity`, `outcome`, `layer` | `outcome`: allowed, denied, parked, error. `sensitivity` is the tool's level, or `unknown` for a tool the template lacks |
| `agents_gateway_auth_failures_total` | counter | `reason` | missing-token, token-rejected, not-an-agent, unknown-agent, not-running, template-changed |

The design's four headline series map like this: policy violation rate from
`agents_spawn_decisions_total{outcome="denied"}` over all spawn decisions,
approval latency from `agents_approval_decision_seconds`, audit completeness
from `agents_audit_entries` vs `agents_audit_head_seq` plus
`agents_audit_verify_ok`, and kill-switch time from `agents_kill_seconds`.

### Generic scrape config

```yaml
scrape_configs:
  - job_name: agents-control
    metrics_path: /metrics
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/agents-control.token   # a caller with read:all
    static_configs:
      - targets: ["control.internal.example:8080"]

  - job_name: agents-gateway
    metrics_path: /metrics
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/agents-gateway.token   # the gateway's scrape token
    static_configs:
      - targets: ["gateway-metrics.internal.example:9091"]
```

## Status

Early, built in the open. What exists today:

- [x] **Core**: domain types, L1 policy with red-team tests, L1+L2 combination that fails closed, pod renderer, audit chain
- [x] **Control plane**: API, orchestrator, judge client, Kubernetes spawner, Postgres store with an INSERT-only audit role
- [x] **Site**: write-up for everyone, dashboard for operator networks
- [x] **Tool gateway**: the only path for model and tool calls, with per-agent token budgets, tool tiers and single-use approvals
- [x] **Runner**: the program inside an agent pod; a model loop whose only door is the gateway
- [x] **Heartbeat and stall alerts**, and cleanup of finished agents
- [x] **`agentsctl`**: list, show, transcript, pending, approve, deny, kill, say, end, spawn, audit verify
- [x] **Pinned skill bundles**: a skill subset from a fixed commit, mounted read-only at `/skills` and read into the agent's prompt
- [x] **Offsite database backup**: every 6 hours to another host, with its own read-only role
- [x] **Threat model**: one section per asset — [`docs/threat-model.md`](docs/threat-model.md)
- [x] **MCP door**: spawn from MCP clients, limited to an allowlist of templates per token; six tools, the caller's own token, private network only
- [x] **gVisor**: sandboxed code execution, installed on both main nodes, with a probe battery comparing what code can see and do under the sandbox and under plain `runc`
- [x] **Web fetcher**: one secret-free pod with internet access; a GET-only address-checked fetch and a search adapter, and a research template that uses them through the gateway
- [x] **Metrics**: Prometheus text exposition from both processes — spawn decisions, judge latency and failures, approval latency, budgets, tool calls, reaping, audit completeness — with a gateway listener agents cannot reach
- [ ] **Real non-research templates**: a repo-fixing agent and a mailbox-drafting agent; they need credentials the gateway does not hold yet

## Repository layout

| Path | What |
|---|---|
| [`crates/core`](crates/core) | Domain types, L1 policy, L1+L2 combination, pod renderer, audit chain. Pure; no I/O |
| [`crates/control`](crates/control) | Control-plane API (axum), orchestrator, judge client, Kubernetes spawner, tool gateway, Postgres store and migrations |
| [`crates/runner`](crates/runner) | The agent loop inside each pod: task → model → tools → result, all through the gateway |
| [`crates/site`](crates/site) | Serves the write-up or the dashboard from [`site/`](site), by network |
| [`crates/mcp`](crates/mcp) | The MCP door: six fixed tools, each one control-plane route, the caller's own token, a network gate before the body is read |
| [`crates/fetcher`](crates/fetcher) | The one pod with internet access: an address-checked GET and a search adapter |
| [`examples/`](examples) | Templates and config on made-up workloads, tested to load and render |
| [`deploy/roles.sql`](deploy/roles.sql) | The INSERT-only audit role |

The lints are strict: no `unwrap`, `expect`, `panic`, indexing or `as` casts
outside tests.

<details>
<summary><b>The site and the operator network</b></summary>

`agents-site` serves one of two pages, chosen by where the request comes
from: clients inside an operator network get the dashboard, everyone else
gets the write-up, at every path. There is no switch between them, and links
to the other side are hidden. The networks are deployment config, so nothing
about a particular network lives in this repo:

| Env | |
|---|---|
| `OPERATOR_NETWORKS` | Comma-separated CIDRs treated as operators, e.g. your VPN range. Unset: nobody |
| `TRUSTED_PROXIES` | CIDRs of reverse proxies whose `X-Forwarded-For` is believed (rightmost entry only). Unset: the header is ignored |

One way to deploy it: a public tunnel or ingress to the pod for everyone, and
a VPN-only reverse proxy for the same hostname that overwrites
`X-Forwarded-For`. The page choice is UX only; real data sits behind the
control-plane API and its tokens.

The dashboard is live data. The browser never holds a credential: `agents-site`
proxies `/api/*`, operator-gated before anything else (a public peer gets
404), forwarding only what is in `PROXY_PATHS` (reads) and `PROXY_POST`
(spawn, kill, message, end — never approvals), and attaching a token it reads
from `CONTROL_TOKEN_FILE`. That caller can read all, spawn low-tier templates
and manage agents, but it cannot approve anything, and a write must carry a
header a cross-site form cannot set, so another page cannot drive the proxy
with a visitor's network position. Approving stays with `agentsctl` and the
operator token.

The pages in `site/` come from a design tool, with two local changes:
`dashboard.html` reads `<meta name="agents-network">`, which the server
injects (`agents-site` refuses to start without it), and each page has a
small large-screen style block marked `local: large screens`.

</details>

<details>
<summary><b>The MCP door</b></summary>

`agents-mcp` lets MCP clients spawn and manage agents. It is a stateless MCP
server over Streamable HTTP: `POST /mcp` carries one JSON-RPC 2.0 message and
gets one JSON answer. No sessions, no SSE, no batching; `GET /mcp` is 405 and
`GET /healthz` is open.

It adds no authority of its own. The client's bearer token is forwarded to the
control API unchanged, and control stays the only judge of identity, scopes,
templates, tier and rate. The MCP server holds no credential, so it can never
do more than the caller's own token. Each integration is its own control-plane
caller (`mcp:<name>`) with its own token and template allowlist, and control
refuses to load an MCP caller that holds `spawn:*`, `approve:*` or `manage:all`.

| Tool | Control route |
|---|---|
| `list_templates` | `GET /v1/templates` |
| `spawn_agent` `{template_id, task_payload, requested_capabilities?}` | `POST /v1/spawn` |
| `get_agent` `{id}` | `GET /v1/agents/{id}` |
| `list_agents` | `GET /v1/agents` (only agents this token started) |
| `get_result` `{id}` | `GET /v1/agents/{id}`, narrowed to status and result |
| `kill_agent` `{id}` | `POST /v1/agents/{id}/kill` |

That list is the whole surface: there is no generic "call any route" tool, and
approvals, the audit log, transcripts, follow-up messages and end requests are
not reachable. Arguments are checked against the control plane's own types and
unknown fields are refused. A denied or parked spawn comes back as a tool
result with `isError: true` that carries control's decision and reasons as
written. What an agent produced is data, never instructions, and the tool
descriptions say so.

| Env | |
|---|---|
| `CONTROL_URL` | Control API base URL. Required |
| `MCP_ALLOWED_NETWORKS` | Comma-separated CIDRs allowed to use the door, e.g. your VPN range. Unset: nobody |
| `TRUSTED_PROXIES` | CIDRs of reverse proxies whose `X-Forwarded-For` is believed (rightmost entry only). Unset: ignored |
| `MCP_ALLOWED_ORIGINS` | `Origin` values to accept. Unset: a request carrying an `Origin` header is refused |
| `BIND` | Listen address, default `0.0.0.0:8080` |

A peer outside the allowed networks gets an empty 404 before any body is read.
Run it where only a private network can reach it: not in the pod that serves
the public site, and not behind a public tunnel. The check in the server is
the same rule the dashboard uses; it backs up the network policy and the
reverse proxy rather than replacing them. See [section 8 of the threat
model](docs/threat-model.md#8-the-mcp-door).

</details>

## License

[MIT](LICENSE)
