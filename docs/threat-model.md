# Threat model

One section per asset, because "an agent is compromised" is not a threat model
— it is the start of one. Each section names what is being protected, who would
attack it, how, and what stops them. Where a control is weak, that is written
down rather than left implied.

The invariant everything rests on: **the blast radius of a compromised agent is
exactly the permissions its template granted it, and nothing more.** The model
inside the agent is not a security boundary; assume it can be talked into
anything.

---

## 1. The cluster and the other namespaces on it

**Protecting:** the node, and every other namespace (lawcrawl, mossverket,
accounted, gradr-dev, media).

**Attacker:** code running inside an agent pod, having convinced the model to
try, or exploiting the runner.

**How they would try it:** reach the API server or another service over the
pod network; mount a host path; read a ServiceAccount token; exploit a
container escape.

**What stops them:**

- A dedicated ServiceAccount with **no token mounted at all**
  (`automountServiceAccountToken: false`), so there is no cluster credential in
  the pod to steal.
- No Role or RoleBinding is ever created for an agent. The renderer cannot emit
  one, so an agent has zero cluster API access by construction.
- Default-deny egress: the only destination is the tool gateway, plus DNS.
  Reaching lawcrawl or the API server is not a policy the agent can satisfy.
- PSA `restricted` on `agents-exec`: non-root, read-only root filesystem, all
  capabilities dropped, no privilege escalation, `RuntimeDefault` seccomp.
- No hostPath, no host network, no privileged.

**Residual risk:** a container escape from runc itself. gVisor is the answer to
that and is not installed yet (§7), which is why code execution is refused
until it is.

A runner that dies is noticed: its pod stops being `Running` and the reaper
fails the agent within about a minute, rather than leaving it looking alive.

---

## 2. Cluster secrets and other namespaces' credentials

**Protecting:** whatever Secrets live in `agents-system` and elsewhere —
especially other namespaces' cloud keys.

**Attacker:** the same pod-level attacker, using the orchestrator's identity
indirectly, or a compromised control plane.

**How they would try it:** ask the control plane to spawn an agent with more
access; read a Secret the orchestrator can see; abuse the orchestrator's Role.

**What stops them:**

- The orchestrator's Role is the narrowest thing that can still work: pods,
  ServiceAccounts and NetworkPolicies in `agents-exec`, plus `configmaps`
  create/delete/get for skill bundles. **No `secrets` at all, no `pods/exec`,
  no `roles`, no `bind`/`escalate`.** Verified by `auth can-i` and printed by
  `apply-m0.sh verify`.
- Templates cannot request a role, so the orchestrator never needs the right to
  grant one.
- The dashboard token is read-only for Secrets in the sense that matters: it
  cannot spawn with capabilities the template does not grant.

**Residual risk:** the `configmaps` grant is namespace-wide within
`agents-exec` (Kubernetes cannot scope by name prefix). Acceptable because
nothing else in that namespace is a ConfigMap — `regcred` is a Secret — but it
is a real width worth knowing.

---

## 3. External side effects with real cost

**Protecting:** money and reputation — sending mail, charging cards, writing to
production systems.

**Attacker:** a prompt-injected agent that decides a refund or an email is part
of its task.

**How they would try it:** call a high-sensitivity tool directly; encode the
intent across several innocent-looking calls.

**What stops them:**

- Every tool call goes through the gateway. There is no path from an agent pod
  to the outside world except that gateway.
- The template's tool list is a hard bound: a tool it does not name does not
  exist for that agent.
- High and critical sensitivity calls additionally pass the semantic judge,
  which sees the declared task and the agent's recent calls, so a split
  escalation is visible as a sequence.
- Critical calls park for a person, always, even when both layers allow.

**Residual risk:** the deterministic checks are only as good as the per-tool
argument rules, which are written per tool. A tool added without rules is a gap
that the semantic layer alone would have to catch.

---

## 4. Lateral movement between agents

**Protecting:** one agent's task data from another agent.

**Attacker:** an agent that wants to read or steer a sibling.

**How they would try it:** call another agent's endpoints; share a volume; use
a shared identity.

**What stops them:**

- Each agent has its own ServiceAccount, its own NetworkPolicy allowing only
  the gateway, and its own pod. There is no shared volume by default.
- The gateway's agent context comes from a projected token scoped to that one
  agent; an agent cannot present another's identity.
- The transcript and result endpoints require `read:all`/`manage:all`, which no
  agent credential carries.

---

## 5. The control plane itself

**Protecting:** the decision-making surface — policy, judge, audit.

**Attacker:** anything that can call the API, including a compromised dashboard.

**How they would try it:** spawn with an unexpected template; approve a parked
item; forge a caller.

**What stops them:**

- Identity comes from the bearer token only; a request's own claimed identity
  is overwritten with the authenticated one.
- Every spawn is checked by L1 (schema, template allowlist, tier ceiling,
  capability grants, rate and concurrency) and then judged by L2, which fails
  closed when unavailable.
- Approval needs `approve:<level>`. The dashboard caller structurally cannot
  approve; that action lives only in `agentsctl` with the operator token.
- The dashboard's proxy allows an explicit list of routes by exact shape; a
  path it does not know is refused before any request is made.

**Residual risk:** the dashboard runs in an internet-facing pod. The token it
holds is deliberately weak (read all, spawn low, manage agents, never approve),
so a compromise of that pod is bounded by §3 and §6 rather than by trust.

Two liveness facts worth having here rather than in a runbook: an agent whose
runner process dies is detected and marked failed within about a minute (its
pod stops being `Running`, whether it exited cleanly, crashed, or vanished),
and a change to a mounted ConfigMap, Secret or template rolls the pods that
read it, so a rotated credential takes effect rather than lingering.

---

## 6. Audit integrity

**Protecting:** the record of what happened.

**Attacker:** anyone who wants a decision to disappear.

**How they would try it:** UPDATE or DELETE an audit row; truncate the table;
rewrite history wholesale.

**What stops them:**

- The app role has INSERT on `audit` and no UPDATE, DELETE or TRUNCATE. This is
  a grant, verified by attempting the write and being refused.
- Rows are hash-chained; `agentsctl audit` re-computes and reports a broken
  chain as a hard failure.
- The database is dumped offsite every 6h by a **read-only role**, so even a
  compromised app cannot alter what the backup copies, and the copy is not a
  live connection an attacker can reach.
- The schema is created by the database owner, never by the app, so the app
  cannot end up owning the tables it is only supposed to append to.

---

## 7. Untrusted code execution

**Protecting:** the node kernel, from code an agent chose to run.

**Attacker:** generated code that tries to escape its container.

**How they would try it:** a kernel exploit from inside the container.

**What stops them:** gVisor, **installed and verified on both cn1 and cn2**
(2026-12-06).
A template that grants `code-exec` must also declare a sandboxed runtime, and
the renderer refuses one without the other, so a code-executing template always
runs under `runsc`. Proven: a pod with `runtimeClassName: gvisor` reports
`Linux version 4.19.0-gvisor` (the sandbox's synthetic kernel, not the host's
5.15), cannot read `/sys/class/dmi/id/*`, and sees a synthetic `/proc/cpuinfo`.

RuntimeClass scheduling routes a `gvisor` pod only to a node that has the
handler, so a code-exec pod cannot land on an unsandboxed node — and now both
main nodes have it. `office-server` does not, so it stays out of the picture
for agent work regardless.

The gap between installing gVisor and trusting it is still the untested part:
a real escape attempt against the installed runtime, not a kernel-version
check, is what makes the boundary worth claiming.

### Installing it (needs root on each node)

Both nodes have `/dev/kvm` and containerd v2.2 with `version = 3` config, so
`runsc` is a runtime handler in the CRI runtime plugin, not a separate daemon.
Do one node at a time, cn2 first: it carries the scratch workloads, cn1
carries etcd and the control plane.

1. **Fetch and verify the bundle.** It ships as one verified archive, not
   loose binaries:

   ```bash
   BASE=https://storage.googleapis.com/gvisor/releases/release/latest/x86_64
   curl -O "$BASE/gvisor.tar.bz2" && curl -O "$BASE/gvisor.tar.bz2.sha512"
   sha512sum -c gvisor.tar.bz2.sha512      # must print OK
   ```

   A sandbox you have not verified is not a boundary. (Confirmed working
   2026-12-06: the archive is ~85 MB and contains `runsc`,
   `containerd-shim-runsc-v1` and a `gvisor-bin/` directory.)

2. **Install into `/usr/local/bin`**, root-owned and executable: `runsc`,
   `containerd-shim-runsc-v1`, and the `gvisor-bin/` files (the sentry,
   netgofer and gofer helpers that sit beside `runsc`).
3. **Register the handler.** In `/etc/containerd/config.toml`, under
   `[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes]`, add:

   ```toml
   [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc]
     runtime_type = 'io.containerd.runsc.v1'
     [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc.options]
       TypeUrl = 'io.containerd.runsc.v1.options'
   ```

   Leave `default_runtime_name = 'runc'` alone: gVisor is opt-in per pod,
   chosen by RuntimeClass, never the default.
4. **Restart containerd** (`systemctl restart containerd`) and confirm it is
   healthy with `systemctl status` and `crictl info | grep -i runc`. Restarting
   it restarts the node's containers, so pod network and DNS can take a minute
   to settle afterwards.
5. **Create the RuntimeClass** once, cluster-wide:
   `kubectl apply` a `RuntimeClass` named `gvisor` with `handler: runsc`.
6. **Prove it before trusting it.** Run a pod with
   `runtimeClassName: gvisor` and confirm inside it that
   `/proc/version` reports gVisor rather than the host kernel. Then a template
   may declare `runtime: { kind: sandboxed, runtime_class: gvisor }`.

Neither node accepts passwordless sudo and `/etc/containerd` is root-owned, so
steps 1–4 cannot be scripted from an unprivileged account — they need a person
with root on the box.

---

## 8. The MCP door

**Protecting:** everything in §1–§7, from a second, machine-driven way in.

**Status:** built (`crates/mcp`, binary `agents-mcp`). It is the one door that
lets *other software* spawn agents, so the shape below was decided before the
code, and the tests pin each line of it.

**Attacker:** an MCP client with a stolen token; an MCP client that a third
party has talked into making a request; the peer agent itself, if its context
is poisoned.

**What the door does:**

- **VPN only, and by network, not by convention.** Three layers, the same shape
  the dashboard uses. The reverse proxy in front listens on the tailnet address
  only (never `0.0.0.0`) and overwrites `X-Forwarded-For`; a NetworkPolicy admits
  ingress only from that proxy's host and egress only to the control plane and
  DNS; and the server itself refuses, before it reads any body, a peer outside
  `MCP_ALLOWED_NETWORKS` (`X-Forwarded-For` is believed only from
  `TRUSTED_PROXIES`, rightmost entry), answering an empty 404. Unset means
  nobody. A pod cannot bind a node's tailnet address, so that bind is the
  proxy's, not the pod's. The door is never published through the Cloudflare
  tunnel that serves the landing page and never runs in `agents-web`. The check
  lives in the server, not in a deploy note someone can forget.
- **Its own caller per integration,** like `mcp:demo`: its own token, its own
  template allowlist, its own tier ceiling and rate limit. A token per client,
  never one shared token for "MCP".
- **Pass-through identity.** The client's bearer token is forwarded to the
  control API unchanged and the door holds no credential, so it can never do
  more than the caller's own token. Control alone decides identity, scopes,
  templates, tier and rate.
- **The same two gates as every other spawn.** MCP is a door, not a short cut:
  L1 and the L2 judge still run, and the judge still cannot be bypassed. A
  denied or parked spawn is returned as an error result with control's
  decision and reasons as written.
- **No scope escalation through the door.** Control refuses to load an MCP
  caller (any `mcp:` id, or kind `mcp`) that holds `spawn:*`, `approve:*` or
  `manage:all`, so an MCP token is `spawn:tier<=N` plus its own `kill:own` and
  `read:agents`.
- **Read only what it started.** `GET /v1/agents` returns only the agents the
  calling token started, and other agents are invisible by id. `read:all` and
  `manage:all` do not widen that for an MCP caller: the first is ignored for
  them, the second is refused at load.
- **Six tools, six routes, nothing else.** `list_templates`, `spawn_agent`,
  `get_agent`, `list_agents`, `get_result`, `kill_agent`; each is one control
  route with arguments checked against control's own types, unknown fields
  refused, and ids restricted to lowercase labels so a path cannot be steered.
  Approvals, the audit log, transcripts, follow-up messages and end requests
  are not tools and are refused if asked for. A browser `Origin` is refused
  unless configured.

**Residual risk:** the tool surface itself is attack surface; it is small and
fixed, but a tool added later widens it, which is why the test pins the exact
list. A stolen MCP token works from anywhere on the VPN until it is rotated:
the door cannot tell it from the real client, so the bounds are control's (the
token's scopes, template allowlist, rate, L1 and L2). Reads are not rate
limited. Whatever an agent wrote reaches the client's model as tool output; the
door labels it as data but cannot make a client treat it that way, so
prompt injection through a result is the client's risk to manage, and a peer
agent driving the door is still an agent whose requests L2 judges rather than
trusts. The in-app network check believes `X-Forwarded-For` from
`TRUSTED_PROXIES`; the dashboard once had that range widened until any pod
could forge the header, so the range must be the proxy's own address and the
NetworkPolicy must admit only that proxy. Tokens cross the reverse-proxy hop to
the pod in plaintext inside the node, as the dashboard's do.

---

## 9. Supply chain

**Protecting:** what an agent is told to do, and what it runs.

**Attacker:** someone who can change a skill, a template, or an image.

**How they would try it:** alter a skill file in the synced repo; push a new
image under the same tag; change a template's tool list.

**What stops them:**

- Skills come from a pinned commit, inlined into a ConfigMap this repo holds;
  what an agent was told is byte-for-byte what that file says, not what the repo
  says today.
- Skill names cannot contain `/` or `..`, so a template cannot read outside the
  checkout.
- Templates are versioned, and a spawn records the version it used. An approval
  that names a stale version is refused rather than silently applied.
- A template or skill change rolls the pods that mount it (the inputs hash), so
  what an agent runs with matches what the template says now, not what it said
  when the pod started.
- Images are pinned by tag, not `latest`; the registry requires credentials.

**Residual risk:** a mutable image tag plus `IfNotPresent` can serve stale code
on a node — this cost real debugging time and the deploy uses content-addressed
tags to avoid it. The rule is in the deploy runbook, not enforced by the
platform.
