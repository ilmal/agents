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
5.15), exposes one DMI entry instead of the host's 25, and sees a synthetic
`/proc/cpuinfo`.

RuntimeClass scheduling routes a `gvisor` pod only to a node that has the
handler, so a code-exec pod cannot land on an unsandboxed node — and now both
main nodes have it. `office-server` does not, so it stays out of the picture
for agent work regardless.

### Probe results (2026-12-06)

`deploy/probes/sandbox-probe.py` ran once per runtime per node (runc and gVisor
on cn1 and cn2, four runs), the way an agent runs: the rendered PSA
`restricted` pod spec, uid 65532, all capabilities dropped, and the renderer's
per-agent NetworkPolicy shape (DNS and gateway only). It makes 34 syscalls with
harmless or deliberately invalid arguments, checks identity, mounts, devices,
secrets and sockets, and makes 12 TCP connects. Installed runsc is
`release-20261130.0` (2026-11-30) on both nodes.

**No alarms in any run:** no ServiceAccount token, no runtime socket, no host
mount beyond the kubelet's own binds, no capability, no privileged call
succeeded, and only the gateway and DNS were reachable.

| Probe | runc | gVisor |
|---|---|---|
| Kernel seen | host 5.15 (cn1), 7.0 (cn2) | synthetic `4.19.0-gvisor` |
| CPU, RAM | host model, 48 threads, 60-63 GiB | 2 vCPU, model `unknown`, sandbox limit |
| `/sys/class/dmi/id` | 25 entries, 19 readable | 1 entry (`product_name`) |
| `mountinfo` | 77-78 mounts, 6 host-backed binds, overlay lowerdir host paths visible | 21 synthetic mounts, no host paths |
| `/proc/kcore`, `/proc/kmsg` | present, EACCES | absent |
| uid, caps, NoNewPrivs, seccomp | 65532, none, 1, mode 2 | identical |
| 26 calls: `mount`, `umount2`, `pivot_root`, `chroot`, `mknod` device, module load, `fsopen`, `setresuid(0)`, `unshare` (user, mount, net), `setns`, `bpf`, `perf_event_open`, `io_uring_setup`, `userfaultfd`, `keyctl`, `open_by_handle_at`, `process_vm_readv`, dmesg read, two `personality` flags, AF_PACKET, raw ICMP, AF_VSOCK | EPERM | EPERM (identical) |
| `name_to_handle_at` | EOVERFLOW (reaches host fs code) | ENOTSUP |
| `personality(PER_LINUX32)` | allowed | EINVAL |
| `socket(AF_NETLINK, NETLINK_NETFILTER)` | allowed (host kernel) | EPROTONOSUPPORT |
| `socket(AF_ALG)` | cn1 EPERM, **cn2 allowed** | cn1 EPERM, cn2 EAFNOSUPPORT |
| ServiceAccount token, docker/containerd/kubelet sockets | none | none |
| Gateway token | audience `tool-gateway` only, 600s, pod-bound | identical |
| TCP to gateway, cluster DNS | connected | connected |
| TCP to API server (ClusterIP and node), kubelet (own and other node), metadata address, postgres (service and pod), control, a service in another namespace, DNS metrics port | timeout (blocked) | timeout (blocked) |

Allowed in both, and harmless: FIFO `mknod`, `ptrace(TRACEME)`, the
`personality` query, a route netlink socket.

**What gVisor changed.** The host kernel, its hardware and its filesystem
layout are not visible, and the calls the seccomp filter lets through are
served by gVisor's own kernel instead of the host's. The rows that differ show
this: netfilter netlink, `AF_ALG` on cn2 and `name_to_handle_at` reach the host
kernel under runc and do not under gVisor.

**Where gVisor was the same as runc, or not better:**

- 30 of 34 syscalls behave identically (26 EPERM, 4 allowed). gVisor enforces
  the pod's `RuntimeDefault` seccomp profile and capability set itself (it
  reports seccomp mode 2), so this battery cannot show that gVisor, rather than
  the profile, denied the 26. Telling them apart needs a pod without seccomp,
  which PSA `restricted` forbids in `agents-exec`; not run.
- gVisor exposes one host-looking DMI field. `product_name` is readable and
  equals the hosts' value (both return the vendor default string, so passthrough
  versus a coincidence cannot be told apart). This corrects the earlier claim
  that DMI is unreadable.
- A gVisor pod has a synthetic `/dev/fuse`; `mount` is denied, so it is unusable
  without privilege.
- External names resolve through cluster DNS under both runtimes, so allowing
  DNS allows a slow exfiltration channel whatever the sandbox.
- The seccomp profile is part of the boundary and differs by node: runc on cn2
  (containerd 2.2.2, kernel 7.0) allows `AF_ALG`, runc on cn1 (containerd 2.2.6,
  kernel 5.15) does not. That fits containerd's default profile changing between
  versions (inferred, not confirmed). Under gVisor the surface is absent either
  way.
- `agents-exec` has no namespace-wide default-deny NetworkPolicy. Egress is
  restricted only by the per-agent policy the control plane creates before the
  pod. The probe used a copy of that shape, so it shows the policy works, not
  that every pod in the namespace has one.

**What this proves, and what it does not.** It is a behaviour probe of an
unprivileged process, run once per configuration. It shows that the first
things a careless or prompt-injected program would try are closed, that nothing
leaks a credential, and it gives a baseline to diff after every runsc,
containerd or kernel change. It is not proof against unknown bugs in gVisor,
runc or the host kernel, and no exploit was attempted. Limits: `ptrace` and
`process_vm_readv` target the sandbox's own pid 1, which is the probe itself;
"blocked" network rows are timeouts against destinations that answered from the
node, except the link-local metadata address (nothing listens on bare metal, so
that row proves nothing) and the control service (also behind its own ingress
policy); one image (Alpine, musl), x86_64 only.

**Keeping it current.** Nothing updates the runsc binary. Check the gVisor
release notes monthly, update within two weeks of a gVisor security advisory,
and re-run `deploy/probes/run.sh` after any runsc, containerd or node-kernel
change (about three minutes a run; `sandbox-probe.py compare` diffs result
files). Read any difference from this table before the node takes agent work.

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

## 9. The web fetcher

**Protecting:** the cluster and the tailnet, from a service that is deliberately allowed to talk to the internet.

**Status:** built (`crates/fetcher`), not yet deployed. It is the only pod outside the gateway's own egress that reaches anything public.

**Attacker:** a page that wants to be fetched from somewhere it should not be; a search result or page body that wants to be read as an instruction; a redirect chain; a body that expands without limit.

**What stops them:**

- **The address policy is a refusal, not a warning.** Only `http`/`https` on ports 80 and 443; no credentials in the URL; an IP literal (including `2130706433`, `0x7f000001`, `127.1`, bracketed IPv6, IPv4-mapped and the deprecated IPv4-compatible form) is parsed and judged, never string-matched. A host name is resolved once, every answer must be public, and the connection is made to the address that was checked, so a second lookup cannot return something else. The NAT64 forms are folded to the IPv4 address they carry and judged as that.
- **Nothing can relax it.** There is no environment variable, config key or flag that widens the address policy; the test-only injection point is a `cfg(test)` stub for a loopback server.
- **Redirects are re-checked one hop at a time**, at most five; a redirect to a private address is refused before the next socket opens.
- **Bounded by construction:** a wall-clock deadline, a 1 MiB read cap applied before and after decompression (so a gzip bomb is cut, not expanded), a content-type allowlist, and a text cap. A body that is not decoded is refused rather than guessed at.
- **Output is data.** Fetched text is returned as text inside JSON, never rendered or parsed as instructions, and the closing `</data>` fence the runner wraps tool output in is defanged so a page cannot end the data block early.
- **Reachable only from the gateway.** Its NetworkPolicy admits one source (the gateway pods) and its egress is DNS, SearXNG and the public internet with every private range excluded — a second lock on the door the in-app policy already closes.
- **No secret of its own.** It holds only the bearer the gateway presents, so it cannot act as anything but "the service the gateway calls".

**Residual risk:** the fetcher can still be used to *exfiltrate* what the agent chooses to put in a URL. An agent that has decided to leak its task text can put it in a query string on a host it names; nothing here can tell that query from a legitimate one. The mitigation is the template's tool list and the agent's purpose, not the fetcher. And a page can be slow, so it costs time; the deadline bounds that but does not remove it.

---

## 10. Shell commands: the three-rung ladder

**Protecting:** the host an agent's command runs on, and everything the command
could reach.

**Attacker:** a model that has been argued into running something it should not
— a destructive command, a credential read, or an attempt to reach the cluster
plane.

**What stops them, in order, each rung only ever stricter than the last:**

1. **The deterministic exact list.** A command is clear only if it is
   byte-for-byte one of a handful of read-only shapes (`pwd`, `ls` of a fixed
   target, `cat` of a `/tmp` path, `id`, `date`, `uname -a`, `whoami`). Any
   metacharacter, any absolute path outside `/tmp`, any other program is *not*
   clear. It cannot be talked around because nothing about it reads the model.
2. **The fast classifier.** A small decision model reads the command and gives
   a calibrated probability that it is routine. It may clear a command only at
   ≥ 0.97 **and** only when the command is not on a sensitive path (a database,
   a credential, a production host, `kubectl`, `docker`). It can never deny and
   can never park; its only other output is "ask the heavy judge".
3. **The heavy judge.** Everything else, including anything the classifier is
   unsure of or that touches a sensitive target, is judged by the model with
   the full task context. A critical tool then parks for a person.

**Why the ladder cannot be walked past:** the first rung is code, not a model;
the second can only skip the third, never the first; and the third is what
decides anything a person has not pre-approved. A command that reaches the
sandbox has either matched the exact list, or been cleared by a very confident
classifier on a non-sensitive target, or been allowed by the heavy judge and,
for a critical tool, by a person.

**Residual risk:** the classifier and the judge are models and can be fooled by
a command crafted to look routine. That is why the exact list is tiny and why
sensitive terms force the heavy judge; the pod's own isolation (gVisor,
read-only root, no token, public-only egress) is the boundary that holds even
if both models are wrong.

---

## 11. Supply chain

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
