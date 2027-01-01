---
type: API
title: sse-proxy — API
description: The HTTP/SSE contract — /events, /notifications, /health, the SSEK8sEvent payload, token acceptance and injection-safety guarantees.
resource: ghcr.io/krateo-platformops/sse-proxy
tags: [api, http, sse]
timestamp: 2026-11-21T00:00:00Z
---

# API

sse-proxy owns **no CRDs** and exposes these HTTP endpoints (`main.go`): `/events`, `/audit`, `/notifications`, `/health` and `/openapi.json`. All payload
shapes mirror the frontend's `SSEK8sEvent` TypeScript interface.

## `GET /events` — JSON snapshot

Returns recent Kubernetes events as a JSON array of `SSEK8sEvent`, newest first.

| Query param | Constraint | Effect |
|---|---|---|
| `composition_id` | must be an RFC 4122 UUID, else `400` | server-side filter on the event's `krateo.io/composition-id` attribute, which covers the composition's own events and those of the resources it manages (see [overview](./overview.md)) |
| `reason` | at most 128 bytes of UTF-8 without control characters, else `400` | only events with exactly this reason (upper and lower case count) |
| `involved_object_uid` | must be an RFC 4122 UUID, else `400` | only events about the object with this uid (`involvedObject.uid`). Events about a Node often carry its name there and can't be asked for this way |
| `limit` | clamped to `[1, 200]`, default `200` | max rows |
| `window` | a Go duration (`6h`, `90m`); default `EVENTS_DEFAULT_WINDOW` (`168h`), clamped to `EVENTS_MAX_WINDOW` (`168h`, `otel_logs`' TTL); unparseable or non-positive ⇒ `400` | how far back to look. Without it the read covers everything the table retains, as before reads were bounded, so existing callers need no change; pass a narrower window for less history or a cheaper read. Every query is time-bounded; there is no unbounded form |

The filters can be combined with each other, with `window` and with `limit`; an empty value is no filter. They apply before the
limit, so an event is found also behind more than 200 newer ones. To look for one event of one object, pass both `reason` and
`involved_object_uid`.

All params are bound as ClickHouse query parameters, never concatenated into SQL.
Auth (mandatory): `Authorization: Bearer <jwt>` or the session cookie. With RBAC
scoping on, results are additionally filtered to the caller's authorized namespaces
(empty scope ⇒ `[]`, no ClickHouse round-trip). A tenant sees audit records and events from
the creation of its namespace onwards, on `/events`, `/audit` and `/notifications` (`NAMESPACE_SINCE`
sets a different start for named namespaces).

### Completeness headers and the query deadline

The body is always a JSON array of `SSEK8sEvent` (possibly empty). Two response headers
say how complete it is; both are listed in `Access-Control-Expose-Headers`, next to `Retry-After`.

| Header | Values |
|---|---|
| `X-Events-Status` | `complete`: the full answer for the window. `partial`: the deadline passed after a narrower window finished; the body is the full answer for that narrower window and nothing older. `timeout`: the deadline passed before any window finished; the body is `[]` |
| `X-Events-Window` | seconds the body is a complete answer for: the requested window when `complete`, the narrower window when `partial`, `0` when `timeout` |

The deadline is `EVENTS_QUERY_TIMEOUT` (default `4s`) for all of one request's ClickHouse
work, inside an end-to-end `EVENTS_REQUEST_TIMEOUT` (default `8s`) that also covers the RBAC
scope resolution before it. When the resolution was slow, the ClickHouse work is cut to end
100 ms before the request deadline. Both sit below snowplow's 10 s upstream timeout, so a slow
ClickHouse or a slow scope resolution produces a `200` with `X-Events-Status: timeout` or
`partial` instead of a cut-off request and a `5xx`. If the request deadline passes before the
scope is resolved, the answer is `200` `[]` with `X-Events-Status: timeout` and
`X-Events-Window: 0`, and no ClickHouse query runs: rows are never served without a scope.
A caller that goes away before the answer gets `499` (client closed request), logged at INFO
as `caller canceled`: it is not a server error, so the server span stays `Unset`, and so does
the aborted ClickHouse client span, which carries `sse_proxy.caller_canceled=true`.
ClickHouse stops at the same time: every query carries `max_execution_time` (the time left)
and `cancel_http_readonly_queries_on_client_close=1` with `readonly=2`. A deadline is logged
at most once a minute, with the number of suppressed occurrences. Any other ClickHouse
failure is still a `500`.

### How the read stays cheap

- The window is compared on both time columns, `TimestampTime` and `Timestamp`, with the same
  result as on either one. `otel_logs` exists in two forms, partitioned and ordered by the one or
  the other, and the read skips parts and granules in both.
- The request tries `1h`, then `24h`, then the requested window, stopping at the first that
  fills `limit`. A narrower window that already holds `limit` rows is provably the same
  answer as the wider one, because the query is `ORDER BY Timestamp DESC LIMIT n`.
- A scoped read also filters on `ResourceAttributes['k8s.namespace.name']`, which the
  `idx_res_attr_value` bloom index can prune. The exact
  `involvedObject.namespace` predicate stays as the authority on scope.
- `involved_object_uid` also asks for the last group of the uid as a word of the body, which a text index over `lower(Body)` can
  prune. `reason` alone has no index: when fewer than `limit` events match, the whole window is read. Pass
  `involved_object_uid` or a narrower `window` with it.

## `GET /audit` — audit records

Returns recent audit records as a JSON array, newest first; `limit` as for `/events`. The fields are described in
`GET /openapi.json`. The outcome and the object of a record are read under their current names, and under the older
ones for a record that has only those:

| Field | Attribute | Older attribute |
|---|---|---|
| `outcome` | `krateo.audit.outcome` | `outcome` |
| `resourceGroup` | `krateo.audit.object_ref.api_group` | `k8s.resource.group` |
| `resourceVersion` | `krateo.audit.object_ref.api_version` | `k8s.resource.version` |
| `resource` | `krateo.audit.object_ref.resource` | `k8s.resource.resource` |
| `resourceName` | `krateo.audit.object_ref.name` | `k8s.resource.name` |

`outcome` is `success`, `failure`, `denied` or `unknown` (the result of the call is not known). It is empty for a record
written before a change was made: the result of that change is a record of its own.

## `GET /notifications` — the SSE stream

Also served at `/notifications/`. Response is `text/event-stream` with
`X-Accel-Buffering: no`; the server writes:

- `: connected` — an initial comment confirming the subscription;
- `: keepalive` — a comment every 25 s;
- `: token expired` — the last line of a stream whose token has expired, see below;
- `: scope unavailable` — the last line of a stream whose RBAC scope could not be resolved
  again, see below;
- event frames:

  ```
  event: <topic>
  data: <SSEK8sEvent JSON>
  ```

  where `<topic>` is `krateo` (the global firehose) or a composition id.

| Query param | Effect |
|---|---|
| `composition_id` | subscribe to that composition's topic only; absent ⇒ the global firehose (the client filters by SSE event name) |

Credentials, in order: `Authorization: Bearer` header, then the session cookie
(`krateo-session`). A request with `access_token` or `token` in the query string gets 401
even with valid credentials, because a URL reaches access logs and spans. CORS preflights
are answered before authentication. A token issued for another recipient (its `aud` lists no name of
[`TOKEN_AUDIENCE`](./configuration.md#a-tokens-audience-audiencego)) gets 401 on every route; a sign-in token has no `aud`. With the
[sign-in check](./configuration.md#sign-in-check-signingo--opt-in-off-by-default) on, a token issued before the person's sign-out gets
401 (`SessionEnded`) on every route that takes one, a token of a person without a known sign-in 401 (`SessionCredentialMissing`), and 503
when the person is blocked (`SignInBlocked`) or it cannot be told. [What a caller should do](#401-403-and-503-what-the-caller-should-do) is below. Slow consumers drop messages (a buffer of one full poll, 500 messages) rather than stall the
hub.

### How long a stream lasts

A stream is authorized at connect, and the server keeps it within what that authorization
allows while it is open:

- **It ends when its token expires.** At the token's `exp` the server writes
  `: token expired` and closes the stream, so a stream never outlives the token it was
  opened with. Every token that gets here carries an `exp`: a token without one is refused
  with 401 before any stream opens.
- **With RBAC scoping on, its scope is re-resolved** every `RBAC_SCOPING_CACHE_TTL`
  (60 s) and replaces the connect-time scope, checked when the hub queues a message and
  again when the stream writes it. A namespace the caller has lost stops arriving within
  at most twice the TTL, since a resolution may be served from a cache entry up to one TTL
  old. If the scope cannot be resolved, the server writes `: scope unavailable` and closes
  the stream: it fails closed, as at connect.

Either way a client reconnects with a current token, which is validated and scoped again.
The stream carries live events only and has no resume, so a client that must not miss
events backfills the gap with `GET /events?window=<gap>` and de-duplicates by
`metadata.uid`.

## `GET /openapi.json`

An OpenAPI 3.1 description of every route above, with parameters, response shapes, the
`text/event-stream` framing of `/notifications` and the security each route enforces. It takes
the same token as the data routes: an anonymous request answers 401. Only `/health` is open.
The document is the `openAPIDocumentTemplate` constant in `openapi.go`; `openapi_test.go` fails
when it and the routes `buildMux` registers differ, or when a route's declared security
differs from whether it sits behind `requireBearer`. Change a route and the document together.

## `GET /health`

Always unauthenticated; `200 ok`. Used by the liveness/readiness probes.

## The `SSEK8sEvent` payload

```json
{
  "metadata":       { "name": "...", "namespace": "...", "uid": "...", "creationTimestamp": "..." },
  "involvedObject": { "apiVersion": "...", "kind": "...", "name": "...", "namespace": "...", "uid": "..." },
  "reason": "...",
  "message": "...",
  "type": "Normal | Warning",
  "firstTimestamp": "...", "lastTimestamp": "...", "eventTime": "...",
  "source": { "component": "..." },
  "compositionId": "krateo.io/composition-id or empty",
  "composition": { "id": "...", "namespace": "...", "name": "..." }
}
```

`composition` is present only when the event carries a composition id, so a cluster-wide
event has no `composition` key at all. `namespace` and `name` are omitted when empty: they
come from `krateo.io/composition-namespace` and `krateo.io/composition-name`, which
otel-collector writes from 1.0.8 on, so older rows give `{"id": "..."}` only. `compositionId`
stays, with the same id, for existing clients. `/events` and the `/notifications` stream
carry the same shape.

`metadata` mirrors the involved object (name/namespace/uid) and `firstTimestamp` /
`lastTimestamp` / `creationTimestamp` all carry the resolved event time — the proxy
reconstructs the shape from the flattened ClickHouse row.

## Failure modes

| Condition | Response |
|---|---|
| missing/invalid/expired JWT, or a correctly signed one without an `exp` claim (auth on) | `401` (plumbing error shape; no token material echoed) |
| a verified token issued for another recipient (`aud` without a name of `TOKEN_AUDIENCE`) | `401` with `details.causes[0].reason` `TokenAudienceMismatch` and the challenge `Bearer error="invalid_token"`; signing in again doesn't help. A WARN `refused: the token was issued for another recipient` with `reason` `audience_mismatch` and the route, at most once a minute with a suppressed count, and nothing from the token; `sse_proxy_token_refusals_total` counts each one |
| authn's signing key unavailable (JWKS unreachable, or no key for the token's `kid`) | `503`, and a WARN `token signing key unavailable; answered 503` with `reason` (`jwks_unavailable` or `unknown_kid`) and the `kid`, at most once a minute per reason with a suppressed count. The token is never logged. The body's text is fixed; the cause is in the log |
| malformed `composition_id` or `window` | `400` |
| `/events` deadline (`EVENTS_QUERY_TIMEOUT`, or `EVENTS_REQUEST_TIMEOUT` during scope resolution) | `200` with `X-Events-Status: partial` or `timeout` (above); `timeout` with `[]` when the scope was not resolved in time |
| `/audit` deadline (`AUDIT_QUERY_TIMEOUT`, or `AUDIT_REQUEST_TIMEOUT` including scope resolution) | `500`, like any `/audit` ClickHouse failure |
| the caller went away (`/events`, `/audit`; every route that takes a token, while the sign-in check is waited for) | `499`, INFO `caller canceled`; no ERROR line; server span and ClickHouse client span `Unset`, the client span with `sse_proxy.caller_canceled=true` |
| ClickHouse or RBAC-scope resolution error | `500` (fail closed — a scoping error never widens access) |

### 401, 403 and 503: what the caller should do

The cause is `details.causes[0].reason` in the body; "none" means that the body has no `details`. `Retry-After` is in seconds, and every route
exposes it to cross-origin readers. The rows marked (check) exist only with the [sign-in check](./configuration.md#sign-in-check-signingo--opt-in-off-by-default) on.

| Status | Cause | When | `Retry-After` | What the caller should do |
|---|---|---|---|---|
| `401` | none | no token, an expired or invalid one, one without `exp`, or a token in the query string | no | get a new token (sign in again) and send it in the `Authorization` header or the session cookie |
| `401` | `TokenAudienceMismatch` | the token was issued for another recipient | no | send a token issued for sse-proxy, or a sign-in token; signing in again and sending the same kind of token doesn't help |
| `401` | `SessionEnded` (check) | the token was issued before the person's sign-out | no | sign in again; don't send this token again |
| `401` | `SessionCredentialMissing` (check) | no sign-in of the token's person is known, and the token is 30 s old or older, or has no `iat` | no | sign in again |
| `401` | another one of `SIGN_IN_CHECK_ENDING_CAUSES` (check) | the token no longer counts | no | sign in again |
| `403` | | sse-proxy itself never answers `403` | | one comes from something in front of it, such as a gateway |
| `503` | none | the signing key for the token is not available | no | keep the token and try again, with waits that grow |
| `503` | none (check) | it can't be told whether the token counts, or no sign-in of the token's person is known and the token is younger than 30 s | `5` | keep the token and try again after `Retry-After` |
| `503` | `SignInBlocked` (check) | the person is blocked | `5` | don't sign in again; try again after `Retry-After`, and tell the person if it stays |
| `503` | none; the body's `reason` is `RBACScopingDisabled` | `/audit` on a server without `RBAC_SCOPING_ENABLED` | no | don't try again; the server's configuration has to change |

An open stream that is ended gets no status: the server closes it after a comment line. The caller connects again, and the answer to that is one of these.

## Metrics (when `OTEL_METRICS_ENABLED`)

`sse_proxy_connected_clients` (gauge), `sse_proxy_events_delivered_total` (counter),
`sse_proxy_poll_errors_total` (counter), `sse_proxy_token_refusals_total` (counter, `reason`
`audience_mismatch`: verified tokens issued for another recipient) — exported over OTLP, meter
`github.com/krateo-platformops/sse-proxy`.
