---
type: Configuration
title: sse-proxy — configuration
description: Every env var sse-proxy reads, with defaults and release-state caveats, and how the deployed chart in clickstack-chart wires them.
resource: ghcr.io/krateo-platformops/sse-proxy
tags: [configuration, env]
timestamp: 2026-11-11T00:00:00Z
---

# Configuration

The whole config surface is **environment variables** — no flags, no config files.
Grouped by the file that reads them.

## Core (`main.go`)

| Var | Default | Purpose |
|---|---|---|
| `CLICKHOUSE_URL` | `http://krateo-clickstack-clickhouse.clickhouse-system.svc:8123` | ClickHouse HTTP endpoint the poller and `/events` query. The code default is a bare-local convenience; the **deployed** chart sets `http://krateo-clickstack-clickhouse-clickhouse-headless.krateo-system.svc:8123` — always set this explicitly. |
| `CLICKHOUSE_USER` | `default` | ClickHouse basic-auth user |
| `CLICKHOUSE_PASSWORD` | empty | ClickHouse basic-auth password (chart: from the `clickhouse-credentials` Secret, optional) |
| `LISTEN_ADDR` | `:8080` | listen address |
| `EVENTS_REQUEST_TIMEOUT` | `8s` | deadline for one whole `/events` request: RBAC scope resolution and all ClickHouse work together (Go duration). Keep it below the caller's upstream timeout (snowplow: 10 s). If it passes before the scope is resolved, the answer is `200` `[]` with `X-Events-Status: timeout`, never unscoped rows |
| `EVENTS_QUERY_TIMEOUT` | `4s` | deadline for one `/events` request's ClickHouse work, all windows together (Go duration). It is a part of `EVENTS_REQUEST_TIMEOUT`, not added to it: when scope resolution was slow, the ClickHouse work is cut to end 100 ms before the request deadline, so the partial answer still arrives in time |
| `EVENTS_DEFAULT_WINDOW` | `168h` | window of an `/events` request without `?window=` (Go duration; never above `EVENTS_MAX_WINDOW`). The default equals the max, so a request without `window` returns what it did before reads were bounded |
| `EVENTS_MAX_WINDOW` | `168h` | widest window an `/events` request may ask for (Go duration). `168h` matches `otel_logs`' 7-day TTL |
| `AUDIT_REQUEST_TIMEOUT` | `8s` | deadline for one whole `/audit` request: RBAC scope resolution and the query together (Go duration). On the deadline `/audit` answers `500`, wherever it passes. Keep it below the caller's upstream timeout |
| `AUDIT_QUERY_TIMEOUT` | `8s` | deadline for one `/audit` request's ClickHouse query (Go duration), capped by what is left of `AUDIT_REQUEST_TIMEOUT`. On the deadline `/audit` answers `500`, as for any ClickHouse failure; there is no partial answer |

Every ClickHouse query (`/events`, `/audit` and the poller) sets `readonly=2`,
`cancel_http_readonly_queries_on_client_close=1` and, when it has a deadline (`/events`,
`/audit`), `max_execution_time`. The ClickHouse user must therefore be
allowed to change settings (`readonly` 0 or 2); a `readonly=1` user refuses these queries.

## Logging (`logging.go`)

| Var | Default | Purpose |
|---|---|---|
| `LOG_LEVEL` | `info` | `debug` \| `info` \| `warn` \| `error` — JSON slog to stderr, always on |

## Authentication (`auth.go`) — mandatory, enforced by design

Validation is stateless **RS256** against authn's **public** key, resolved by the
token's `kid` from authn's **JWKS** endpoint — the proxy holds no shared secret, and
key rotation needs no redeploy (mirrors snowplow). Only RS256 is accepted (HMAC tokens
are rejected, so algorithm confusion is impossible). The token must carry an `exp` (a
correctly signed token without one is a 401); it is enforced with a 5 s leeway. Auth is **mandatory** — there is
no open/pass-through mode. `URL_AUTHN` has a cluster-internal default, so a JWKS source
is normally always resolved; if **both** `URL_AUTHN` and `JWT_JWKS_URL` are empty the
proxy **refuses to start** (fatal error, logged as `auth ENFORCED (RS256/JWKS,
mandatory)`) rather than serving unauthenticated. For a local dev harness, point
`URL_AUTHN` / `JWT_JWKS_URL` at a fake JWKS server instead.

| Var | Default | Purpose |
|---|---|---|
| `URL_AUTHN` | `http://authn.krateo-system.svc.cluster.local:8082` | authn's base URL (the identical env snowplow reads); the JWKS document URL is derived as `<URL_AUTHN>/.well-known/jwks.json`. Setting this **and** `JWT_JWKS_URL` empty does **not** disable auth — with no JWKS source the proxy refuses to start (fail-closed) |
| `JWT_JWKS_URL` | empty (derived from `URL_AUTHN`) | full JWKS document URL, overriding the `URL_AUTHN`-derived one |
| `JWT_JWKS_CACHE_TTL` | `5m` | how long a fetched JWKS key set is cached (Go duration) |
| `JWT_JWKS_MIN_REFRESH_INTERVAL` | `30s` | minimum gap between JWKS refetches on an unknown `kid` (Go duration) |
| `JWT_JWKS_REQUEST_TIMEOUT` | `5s` | timeout for a single JWKS fetch (Go duration) |
| `REFRESH_SESSION_COOKIE` | `krateo-session` | cookie name every authenticated path reads the token from (snowplow's convention) |

## RBAC scoping (`rbac.go`) — opt-in, off by default

| Var | Default | Purpose |
|---|---|---|
| `RBAC_SCOPING_ENABLED` | `false` | enforce SubjectAccessReview-derived per-tenant namespace scoping. **Requires the JWKS source to resolve** (auth is always on); since the proxy already refuses to start with `URL_AUTHN` and `JWT_JWKS_URL` both empty, scoping identity is always backed by a verified token |
| `RBAC_SCOPING_VERB` | `list` | the RBAC verb the scoping check keys on |
| `RBAC_SCOPING_RESOURCE` | `events` | the RBAC resource |
| `AUDIT_SCOPING_VERB` | *(inherits `RBAC_SCOPING_VERB`)* | the RBAC verb `/audit` keys on, separately from `/events` |
| `AUDIT_SCOPING_RESOURCE` | *(inherits `RBAC_SCOPING_RESOURCE`)* | the RBAC resource for `/audit` |
| `AUDIT_SCOPING_APIGROUP` | *(inherits `RBAC_SCOPING_APIGROUP`)* | the RBAC apiGroup for `/audit` |
| `RBAC_SCOPING_APIGROUP` | empty (core) | the RBAC apiGroup |
| `RBAC_SCOPING_CACHE_TTL` | `60s` | per-(user, groups) scope cache TTL (Go duration). Concurrent misses for the same (user, groups) share one resolution, so a burst after an entry expires costs one SubjectAccessReview fan-out, not one per request. Also how often an open `/notifications` stream re-resolves its scope (see [api](./api.md#how-long-a-stream-lasts)) |
| `NAMESPACE_SINCE` | *(empty)* | a JSON object from namespace name to a UTC time to the second, for example `{"tenant-a":"2026-12-01T00:00:00Z"}`: the namespace's records are visible from that time instead of from its creation. For restored clusters or an exception. Never read from the namespace object. The entry applies to the name, whatever the namespace's creation time; remove it when the namespace is deleted. The proxy logs each entry at start. A date still to come is refused, like a key that is not a namespace name or a value that is not such a time: the proxy does not start |
| `KUBERNETES_API_URL` | in-cluster | Kubernetes API endpoint override (tests / local runs; in-cluster uses the mounted ServiceAccount token + CA) |

The ServiceAccount needs `create subjectaccessreviews.authorization.k8s.io` and
`list namespaces` ([`deploy/deployment.yaml`](../deploy/deployment.yaml)).

## Sign-in check (`signin.go`) — opt-in, off by default

The check applies to the notification streams only (`/notifications` and `/notifications/`). `/events`, `/audit` and `/openapi.json` never ask it and behave exactly as with the check off, also while the address does not answer. Open point: a token whose sign-in was ended can still read `/events` and `/audit` until it expires, as before.
With `SIGN_IN_CHECK_URL` empty nothing is asked and everything is as before. With an address set, the person's own token is shown to that ONE address when a stream opens, and then at an interval while it stays open, so a stream ends soon after the person's sign-ins are ended, not only when the token expires.

| Variable | Default | Meaning |
|---|---|---|
| `SIGN_IN_CHECK_URL` | empty (off) | absolute http(s) URL, with a host and no user info, query or fragment; a value that is not one stops the start. The question is a `GET` with `Authorization: Bearer <the token>`, `User-Agent: sse-proxy` and no other parameter |
| `SIGN_IN_CHECK_INTERVAL` | `30s` | how often an open stream asks again (spread by plus or minus a fifth) |
| `SIGN_IN_CHECK_GIVE_UP_AFTER` | `5m` | an open stream ends after this long without a clear answer |
| `SIGN_IN_CHECK_TIMEOUT` | `2s` | the limit of one question |
| `SIGN_IN_CHECK_MAX_IN_FLIGHT` | `8` | questions out at once |

Answers: a `401` whose JSON body has `details.causes[0].reason` means the token no longer counts; the body and the `WWW-Authenticate` challenge are passed on byte for byte, and an open stream ends with a comment line. A `400` whose body says that a query parameter is missing means the token was accepted: it counts. Anything else is unknown: a `200` event stream (closed at once), another `4xx`, a `5xx`, a redirect (never followed), no answer in time, a body over 4 KB. Every request is answered by a question that began after it arrived, never by an older answer, so a person who has just signed out everywhere cannot open. Unknown at the start gets one retry inside `SIGN_IN_CHECK_TIMEOUT`, then a `503` and no stream. While streams are open there is ONE loop per token (asking every `SIGN_IN_CHECK_INTERVAL` times 0.8 to 1.0) that tells all of that token's streams at once, so a stream ends within the interval plus the time limit of one question, with any number of tabs; unknown is asked again and the streams end after `SIGN_IN_CHECK_GIVE_UP_AFTER` without a clear answer. The loop ends with the last stream. The question runs on a context of its own: a caller that leaves does not spoil it for the others. The key in memory is a SHA-256 of the token. The token goes only to the configured address, uses no environment proxy, and is in no log line, error text or metric. Metrics: `sse_proxy_sign_in_questions_total`, `sse_proxy_sign_in_refusals_total`, `sse_proxy_streams_ended_sign_in_total`, `sse_proxy_sign_in_unknown_total`.

## OpenTelemetry (`telemetry.go`) — gated, default-off

| Var | Default | Purpose |
|---|---|---|
| `OTEL_ENABLED` | `false` | master gate; the default for both per-signal flags |
| `OTEL_TRACING_ENABLED` | = `OTEL_ENABLED` | traces: otelhttp server spans + ClickHouse client spans, OTLP/HTTP export |
| `OTEL_METRICS_ENABLED` | = `OTEL_ENABLED` | metrics: the three `sse_proxy_*` instruments, OTLP/HTTP export |
| `OTEL_EXPORTER_OTLP_ENDPOINT` (+ standard `OTEL_EXPORTER_OTLP_*`) | SDK defaults | where signals go — read by the OTLP exporters themselves |

With everything off (the default) no provider, exporter or propagator is registered —
behaviour is identical to the pre-OTel binary.

## How the deployed chart wires this

The chart (`clickstack-chart/charts/krateo-sse-proxy`) sets **only**
`CLICKHOUSE_URL`, `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD` (Secret-sourced, optional)
and `LISTEN_ADDR`, from these values:

| Value | Default |
|---|---|
| `image.registry` / `image.repository` / `image.tag` | `ghcr.io` / `krateo-platformops/sse-proxy` / `1.1.2` (`global.imageRegistry` overrides the host for mirrors/air-gap) |
| `replicaCount` | `1` — deliberate: the hub is a stateful in-memory singleton ([overview](./overview.md)) |
| `service.type` / `service.port` | `ClusterIP` / `8080` |
| `clickhouse.url` / `clickhouse.user` / `clickhouse.passwordSecret` | the in-cluster clickstack ClickHouse; `clickhouse-credentials`/`password`, optional |
| `listenAddr` | `:8080` |
| `resources`, `podAnnotations`, `nodeSelector`, `tolerations`, `affinity`, `serviceAccount.*`, `imagePullSecrets` | standard knobs |

Because the chart sets **no** `URL_AUTHN`, the binary falls back to its cluster-internal
default (`http://authn.krateo-system.svc.cluster.local:8082`), so a stock deploy runs
with **auth enforced** against the in-cluster authn's JWKS — no chart change needed.
There is no open/pass-through mode to opt into: clearing `URL_AUTHN` (and `JWT_JWKS_URL`)
would leave no JWKS source, and the proxy would refuse to start rather than serve
unauthenticated. **RBAC scoping and OTel** stay **off** in a stock deploy — the chart exposes
no values for those env vars today, so enabling them means adding the env to the chart
(or using the [`deploy/`](../deploy/deployment.yaml) reference manifest). The chart also
renders the fixed-name `sse-proxy-internal-endpoint` Secret (`server-url` pointing at
its own Service) that snowplow RESTActions consume.

### Separating audit access from events access

`/audit` resolves the caller's namespace scope with its own SubjectAccessReview when any
`AUDIT_SCOPING_*` variable is set, and with the events one otherwise.

**Why it matters.** With none set, the rule that gates the audit trail is
`RBAC_SCOPING_VERB`/`RBAC_SCOPING_RESOURCE` — `list events` by default. So anyone who can list a
namespace's events can also read its audit trail, and an audit-read capability cannot be
distinguished from events access. Setting these separates the two.

**The resource may be virtual.** RBAC permits rules on resources that do not exist as CRDs, and
SubjectAccessReview evaluates them, so a capability marker works with nothing behind it:

```
AUDIT_SCOPING_VERB=get
AUDIT_SCOPING_RESOURCE=auditrecords
AUDIT_SCOPING_APIGROUP=audit.krateo.io
```

Grant it in a ClusterRole and bind it **per namespace** with a RoleBinding for tenants — never
cluster-wide, or the scope resolves to `allowAll` and the caller sees every namespace's rows plus
the cluster-scoped ones.

**Partial configuration inherits.** Setting only `AUDIT_SCOPING_RESOURCE` changes the resource and
leaves the verb and apiGroup as the events scoper's, rather than resetting them to built-in
defaults. Scoping must also be enabled at all (`RBAC_SCOPING_ENABLED=true`); with it off there is no
scope to narrow and `/audit` is not namespace-filtered.

Behaviour is fail-closed either way: a scope that cannot be resolved yields no rows, never all rows.

**`/audit` refuses outright when scoping is off.** With `RBAC_SCOPING_ENABLED` unset or false there is
no scope to apply, and a nil scope is treated as *allowAll* everywhere else in the proxy — correct for
`/events`, which is historic and low-sensitivity, and wrong for the audit trail. So `/audit` returns
**503** with `reason: RBACScopingDisabled` rather than serving every namespace's records to any caller
holding a valid bearer token.

The refusal is in the binary, not a chart default, deliberately: a default protects only the install
paths that use these values, while a compiled-in refusal cannot be dropped by a values file, a
hand-written manifest, or a copied older deployment. It is 503 rather than 403 because the caller's
token is not the problem — the server is in a configuration where it cannot answer safely. The route
stays registered rather than returning 404, so whoever hits it can tell "not configured" from
"not built".
