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
| `TOKEN_AUDIENCE` | empty | comma list of the names this proxy is called by as the recipient of a token, each `<service>.<namespace>`, compared exactly. See below |

### A token's audience (`audience.go`)

sse-proxy checks a token's `aud` as snowplow does, on every route that takes a token, from the header and from the cookie:

| `aud` of the token | Answer |
|---|---|
| none (every sign-in token of authn), or `null` | accepted |
| a string or a list with at least one name of `TOKEN_AUDIENCE` | accepted |
| only other names, an empty string or an empty list | `401`, cause `TokenAudienceMismatch` |
| any other type | `401`, an invalid token |

With `TOKEN_AUDIENCE` empty the proxy has no name, so every token that carries an `aud` is refused. (snowplow, whose
variable of the same name takes one name, checks nothing when it is empty.) A name with whitespace inside stops the start.
Set it to the name the caller asks authn for, usually the Service's: a caller that exchanges a token for this proxy and
the proxy itself must use the same name.

**A further name is for a service that passes its callers' tokens on.** Such a service sends sse-proxy the token it was
called with, and a caller's token that names only that service is refused here. What an entry means: every token issued for
that other service is then accepted here too, also when it is sent to sse-proxy directly. The better way is a token that
names both services in its `aud`; it needs no entry.

A refusal logs the warning `refused: the token was issued for another recipient` with `reason` `audience_mismatch` and the
route, at most once a minute with the number held back, and nothing from the token. The counter
`sse_proxy_token_refusals_total` has every refusal, with the same `reason`. A page that swallows the `401` of a service it
reads through another one can show an empty list: these two explain it. The start line holds the number of names
(`token_audiences`).

**With the [sign-in check](#sign-in-check-signingo--opt-in-off-by-default) on**, a token issued only for sse-proxy is also shown to the checked address. An
address that refuses it without the header `X-Snowplow-Sign-In` has given no clear answer, and the request is a `503`. Sign-in tokens, without `aud`, are not
affected.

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

With `SIGN_IN_CHECK_URL` empty nothing is asked. With an address set, the check applies to **every route that takes a token** (`/events`, `/audit`,
`/notifications`, `/notifications/`, `/openapi.json`; not `/health`): the person's own token is shown to that ONE address, and a token issued before the
person's sign-out stops working soon after it. A token issued after it counts. There is no setting for some routes only. The start line `sign-in check ON` names
the routes. The check says that the sign-in stands; the groups come from the token, so a changed group shows with the next token.

| Variable | Default | Meaning |
|---|---|---|
| `SIGN_IN_CHECK_URL` | empty (off) | absolute http(s) URL, with a host and no user info, query or fragment; a value that is not one stops the start. The question is a `GET` with `Authorization: Bearer <the token>`, `User-Agent: sse-proxy` and no other parameter |
| `SIGN_IN_CHECK_INTERVAL` | `30s` | how often an open stream asks again (times a number between 0.8 and 1.0) |
| `SIGN_IN_CHECK_GIVE_UP_AFTER` | `1m` | an open stream ends when the last answer that the token counts is older than this. It is looked at after a question that got no clear answer, so with a longer `SIGN_IN_CHECK_INTERVAL` the stream goes on until that question |
| `SIGN_IN_CHECK_TIMEOUT` | `2s` | the limit of one question |
| `SIGN_IN_CHECK_MAX_IN_FLIGHT` | `8` | questions out at once for streams. The other routes have 32 places of their own |
| `SIGN_IN_CHECK_ENDING_CAUSES` | `SessionEnded,TokenExpired,TokenInvalid,KeyNotPublished` | comma list of the causes of a `401` (`details.causes[0].reason`, letters and digits) that mean the token no longer counts; a `401` with any other cause, or none, is no answer (a warning with the cause is logged, at most once a minute per cause). `SessionCredentialMissing` and `TokenAudienceMismatch` have a meaning of their own (below): with an address set, the proxy does not start while one of them is in the list |

`SIGN_IN_CHECK_CLEAR_HEADER` is no longer a setting: with an address set, the proxy does not start while it is there.

**The answers.**

| Answer of the address | Meaning |
|---|---|
| header `X-Snowplow-Sign-In: current`, once and with exactly this value, on a `400`, or on a `401` whose only cause is `TokenAudienceMismatch` | the address has looked, and the token counts. Nothing else says so, no text and no other header |
| `401` with a cause of `SIGN_IN_CHECK_ENDING_CAUSES` | the token no longer counts: `401`, body and `WWW-Authenticate` passed on byte for byte. The token's open streams end at once with a comment line |
| `401` whose only cause is `SessionCredentialMissing` | the address has looked, and knows no sign-in of the token's person. `503` with `Retry-After: 5` for a token issued less than 30 s ago, else `401`, body and `WWW-Authenticate` passed on like those of an ending cause; a token without `iat` is not a new one |
| `503` whose only cause is `SignInBlocked` | the person is blocked: `503` with `Retry-After: 5`, the body passed on byte for byte. The token's open streams end at once with the comment line `sign-in blocked` |
| anything else: a `400` without the header, a `401` with another cause or none, a `200` event stream (closed at once), another `4xx`, any other `5xx` (`SignInUnknown` among them), a redirect, no answer in time, a body that cannot be read | unknown |

The `401` with `TokenAudienceMismatch` is for a token issued for sse-proxy alone (`TOKEN_AUDIENCE`): the address does not accept it for itself, and says what
it knows of the sign-in. Such a token is shown to the address like any other.

An answer of up to 512 bytes is passed on byte for byte to everybody who gets it. A longer one, up to 4 KB, goes in full to the request that asked; a request that
uses it again gets a short one with the same status, cause and headers. An answer of more than 4 KB is unknown.

**How long an answer is used.**

| | the address answers | it does not |
|---|---|---|
| ordinary routes | an answer is used again for 5 s, from the start of its question | an answer that the token counts is used until it is 30 s old; any other token gets `503` with `Retry-After: 5` |
| a stream that opens | always a new question | `503`, after one retry |
| an open stream | asked every `SIGN_IN_CHECK_INTERVAL` | asked every 5 s; ends after `SIGN_IN_CHECK_GIVE_UP_AFTER` |

- `SessionEnded` is final: it is kept until the token expires, and no later answer undoes it. The other causes can pass by themselves (a clock that is behind),
  so such an answer is used for 5 s and a later one replaces it.
- That no sign-in is known is never final. It is used again for 2 s, and an older answer that the token counts is not used after it. An open stream ends, with
  the comment line `no sign-in found`, when two such answers in a row were asked for at least 5 s apart; "in a row" means without an answer that the token counts.
- That the person is blocked is never final either. It is used again for 2 s, and an older answer that the token counts is not used after it.
- An ordinary route waits at most 1 s for an answer, the retry included, and then does not ask about that token again for 2 s. An answer to `/events` or
  `/audit` that is already being made is finished.
- 10,000 answers are remembered, in memory only, under a hash of the token. In a full table the oldest answer that a token counts gives way. An answer that keeps a
  token out gets a place beyond that number, up to 20,000 in all (at most about 17 MB, about 11 MB for answers of about 250 bytes); `SessionEnded` is never pushed out. An answer without a place is used for the request that
  asked, and the next request asks again: `sse_proxy_sign_in_not_stored_total` counts these answers, and a warning comes at most once a minute. At the
  limit an answer without a place is not remembered, `SessionEnded` included: the address is asked at each request, and its answer at that moment holds.
- After a restart nothing is remembered, so while the address does not answer every one of these routes is a `503`.

**How soon tokens issued before the sign-out stop working.** Counted from the moment the address no longer says that the token counts, with the default settings:

| | the address answers | it gives no clear answer |
|---|---|---|
| ordinary routes | up to 5 s | up to 30 s |
| an open stream | up to 30 s, plus the time of the question; 5 s more when it says that no sign-in is known | about 65 s, up to 70 s when the questions run into their limit |

The address's own delay comes on top. An answer that is already being made is finished.

**What is needed.** An address that sends the header, with its own view of the sign-ins in order: for snowplow, the route `/refreshes` of 1.12.106 or later,
with its cache and live updates on and `AUTHN_NAMESPACE` set. That version has to run **before** `SIGN_IN_CHECK_URL` is set, and `SIGN_IN_CHECK_URL` is emptied
**before** an older snowplow comes back: with an older one every route is a `503`. Where network rules are enforced, sse-proxy needs a way out to it.

**What to watch.** `sse_proxy_sign_in_refusals_total`, `sse_proxy_sign_in_unavailable_total` (`503`) and `sse_proxy_sign_in_stale_total` (served on an older
answer), each by `route`; `sse_proxy_sign_in_not_found_total` by `route` and `status`; `sse_proxy_sign_in_questions_total`, `sse_proxy_sign_in_unknown_total`, `sse_proxy_streams_ended_sign_in_total`. The warning
`refused: the sign-in check gave no clear answer` comes at most once a minute, with the route, the number held back and `why`: `no_header` (a `400` without
the header), `cause`, `status`, `event_stream`, `body`, `no_answer`, `timeout`, `no_place` or `asked_just_now`.
The INFO line `refused: the sign-in check refused the token` comes at most once a minute per cause, with the route, the cause and the number held back. A caller
that leaves while the check is waited for gets `499` and is in none of these numbers but the questions and, when its question got no clear answer, `sse_proxy_sign_in_unknown_total`.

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
