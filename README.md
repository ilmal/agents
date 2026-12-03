# agents

A control plane that spawns AI agents in throwaway Kubernetes pods with
**only** the permissions a template grants. Every spawn request, and every
risky tool call, passes two independent checks before it runs.

> The blast radius of a compromised agent is exactly the permissions it was
> granted at spawn time, and nothing more. The model is not a security boundary.

Status: **early, being built in the open.** The core and the control-plane
API work and are tested. The tool gateway is next. Not ready for use.

## How it works

- **Two planes.** The control plane is trusted and never runs agent code.
  Agents run in a separate namespace, one pod each, and can reach only the
  tool gateway and the hosts their template names.
- **Templates are the only source of permissions.** A versioned YAML file
  sets the tier, image, runtime, skills, egress targets and tools. A spawn
  request can't ask for anything the template doesn't list.
- **L1, deterministic.** Pure, unit-tested Rust: the template exists and is
  in the caller's allowlist, the tier is within the caller's scope,
  requested capabilities are grantable, code execution has a sandbox, the
  payload is bounded, callbacks are https to allowed hosts, rate and
  concurrency limits hold. Every check runs, so the audit log has every reason.
- **L2, semantic.** A separate judge model with a fixed prompt reads the
  request plus the caller's recent requests and answers allow, deny or
  escalate. If it is missing, slow or unparseable, the answer is deny.
  Critical templates always wait for a person, even when both layers allow.
- **Pods.** Each agent gets its own ServiceAccount with no Kubernetes API
  token, a default-deny NetworkPolicy plus an allowlist, the restricted
  security profile (non-root, read-only root, all capabilities dropped,
  seccomp), and one credential: a projected token valid only at the gateway.
  No Role or RoleBinding is ever created, so the control plane itself never
  needs rights to grant rights.
- **Code execution** is a separate grant that requires a sandboxed
  `RuntimeClass` (gVisor). If the cluster has none, the grant is refused.
- **Audit.** Every decision is appended to a hash-chained log in Postgres.
  The app's database role can INSERT into it but can't UPDATE, DELETE or TRUNCATE it.
- **Runs are never cut short automatically.** Stalls raise alarms; a person
  pulls the kill switch, which deletes the pod and so voids its token.

## Layout

| Path | What |
|---|---|
| `crates/core` | Domain types, L1 policy, L1+L2 combination, pod renderer, audit chain. Pure; no I/O. |
| `crates/control` | Control-plane API (axum), orchestrator, guard client, Kubernetes spawner, Postgres store. |
| `crates/site` | Serves the write-up or the dashboard in `site/`, by network. |
| `examples/` | Example templates and config on made-up workloads. They are tested to load. |
| `deploy/roles.sql` | The INSERT-only audit role. |

## Site and dashboard

`agents-site` serves one of two pages, chosen by where the request comes
from: clients inside an operator network get the dashboard, everyone else
gets the write-up, at every path. There is no switch between them, and links
to the other side are hidden. The networks are deployment config, so nothing
about a particular network lives in this repo:

| Env | |
|---|---|
| `OPERATOR_NETWORKS` | Comma-separated CIDRs treated as operators, e.g. your VPN range. Unset: nobody. |
| `TRUSTED_PROXIES` | CIDRs of reverse proxies whose `X-Forwarded-For` is believed (rightmost entry only). Unset: the header is ignored. |

One way to deploy it: a public tunnel or ingress to the pod for everyone, and
split DNS on the VPN pointing the same hostname at a VPN-only reverse proxy
that overwrites `X-Forwarded-For`. The page choice is UX only; real data sits
behind the control-plane API and its tokens. The dashboard currently shows
mock data.

The pages in `site/` come from a design tool, with two local changes:
`dashboard.html` reads `<meta name="agents-network">`, which the server
injects (`agents-site` refuses to start without it), and each page has a
small large-screen style block marked `local: large screens`.

## API

All routes except `/healthz` need `Authorization: Bearer <token>`. Who you
are comes from the token, never from the request body.

| Route | |
|---|---|
| `POST /v1/spawn` | `{template_id, task_payload, callback_url?, requested_capabilities?}` |
| `GET /v1/agents`, `GET /v1/agents/{id}` | Your agents (operators: all), with their audit trail |
| `POST /v1/agents/{id}/kill` | Delete the pod, void its token |
| `GET /v1/approvals`, `POST /v1/approvals/{id}` | Parked items; `{approve: bool}` |
| `GET /v1/audit`, `GET /v1/audit/verify` | Operators only |
| `GET /v1/templates` | Templates you may spawn |

## Develop

```sh
cargo test                        # core + example checks
docker run -d --rm --name pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55439:5432 postgres:16-alpine
AGENTS_TEST_PG=postgres://postgres:test@127.0.0.1:55439/postgres cargo test   # + end-to-end
```

The lints are strict: no `unwrap`, `expect`, `panic`, indexing or `as` casts
outside tests.

## License

MIT
