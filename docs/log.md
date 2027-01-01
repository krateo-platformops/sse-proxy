---
type: Log
title: sse-proxy — log
description: Curated chronological history — notable changes, decisions and incidents; release notes stay in GitHub Releases.
resource: ghcr.io/krateo-platformops/sse-proxy
tags: [history]
timestamp: 2026-11-21T00:00:00Z
---

# Log

Curated history, newest first.

## 2027-01-01 — `GET /events` reads little in both forms of `otel_logs`
A table partitioned and ordered by `Timestamp` skipped nothing for the window of `GET /events`, which was compared on `TimestampTime` only, so a narrow
window read no less than a wide one. The window and the namespace's start are now compared on both columns, as the poll already did. The answers are the same,
and no setting changes (`eventsSQLTemplate`, `namespaceFilter`).

## 2026-12-29 — the sign-in check holds on every route that takes a token
With `SIGN_IN_CHECK_URL` set, every route that takes a token asks it: `/events`, `/audit`, `/openapi.json` and the notification streams. Ordinary routes use an answer
again for 5 seconds; `SessionEnded` is kept until the token expires. Only the header `X-Snowplow-Sign-In: current` says that a token counts;
the address sends it when it has looked, and it can also come with the `401` for a token issued for sse-proxy alone. So snowplow 1.12.106 or later
has to run before the address is set, and the address is emptied before an older one comes back; else every route is a `503`. `SIGN_IN_CHECK_CLEAR_HEADER` is gone (the proxy does not start while it is set), and `SIGN_IN_CHECK_GIVE_UP_AFTER`
is 1 minute by default. A token of a person of whom the address knows no sign-in gets the address's `401` (`SessionCredentialMissing`), or `503` while it is younger
than 30 seconds; one of a blocked person gets the address's `503`. With no address nothing is asked. In every
case `Retry-After` is readable by a browser, and the `503` for an unavailable signing key has a fixed text ([configuration](./configuration.md#sign-in-check-signingo--opt-in-off-by-default)).

## 2026-12-28 — a token's audience is checked, as in snowplow (1.12.1)
A token that carries an `aud` is accepted only when it lists a name in the new variable `TOKEN_AUDIENCE`; otherwise the answer is `401` with the cause
`TokenAudienceMismatch`. A token without `aud`, which every sign-in token is, is accepted as before. The check is in `validate` (`auth.go`), the one place
that reads a token, so it holds on every route, for the header and the cookie. With `TOKEN_AUDIENCE` empty every token with an `aud` is refused, so a
service that calls sse-proxy with a token issued for it needs the variable set in the same step. A refusal is logged and counted
(`sse_proxy_token_refusals_total`, `reason` `audience_mismatch`) ([configuration](./configuration.md#a-tokens-audience-audiencego)).

## 2026-12-27 — `GET /audit` reads the current names of the outcome and of the object (1.12.1)
`outcome`, `resourceGroup`, `resourceVersion`, `resource` and `resourceName` come from `krateo.audit.outcome` and `krateo.audit.object_ref.*`; a record that has
only the older names is read under those (`auditSQLTemplate`). No field, parameter or setting changes, and the namespace rule applies as before.

## 2026-12-26 — `GET /events` can be filtered by reason and by object (1.12.0)
Two optional parameters: `reason` (exact, at most 128 bytes, the limit of the Kubernetes events API) and `involved_object_uid` (a UUID). They apply before the
limit of 200 rows, in every window, and combine with `composition_id`, `window` and `limit`. The namespace rule applies as before. Without them the query
is the same, letter by letter (`testdata/events_queries.sql`). A backslash in `reason` is doubled for ClickHouse, which reads parameters with escapes.

## 2026-12-26 — events that are stored late reach the live stream (1.11.2)
A poll reads the 30 seconds before the newest sent event again and sends what it has not sent yet, known by a hash of the row's time and body
(`liveOverlap`, `poller.sent`). So an event arrives also when it is stored after a newer one, or in a second that a poll has already seen, and a second
with more than 500 events arrives whole, 500 per poll. What a new client gets is unchanged: the first one starts at most 30 seconds back, one that joins an open stream
gets what comes from then on. The poll query compares `TimestampTime` as well as `Timestamp`, so it reads little whichever of the two the table is ordered by. No setting changes.

## 2026-12-25 — the sign-in check ends streams only for named causes (1.11.1)
A `401` from the checked address ended a stream whatever its cause, so a wrong setting at the other end (an audience mismatch, a missing token) would have ended everybody's streams at the first question. Now only the causes in `SIGN_IN_CHECK_ENDING_CAUSES` (default `SessionEnded`, `TokenExpired`, `TokenInvalid`, `KeyNotPublished`) end a stream; any other cause, or none, is no answer, with a warning that names the cause (letters and digits, at most 64 characters, once a minute per cause). "The token counts" is decided by the response header of `SIGN_IN_CHECK_CLEAR_HEADER` (default `X-Snowplow-Refreshes-Cause:SubscriptionMissing`) when the answer has it, otherwise by the text of the `400` as before. The first ending answer for a token is final for the streams that hold it. The address must be snowplow 1.12.98 or later.

## 2026-12-24 — an optional sign-in check ends a stream when a person's sign-in is ended (1.11.0)
A stream was checked once, when it opened, and then stayed open until its token expired, also after the
person ended all of their sign-ins on another device. With `SIGN_IN_CHECK_URL` set, the person's token
is shown to that one address when a stream opens and at an interval while it is open; a refusal ends
the stream and is passed on byte for byte, and a missing or unclear answer is a 503 at the start (after one retry) and,
while open, ends the streams after `SIGN_IN_CHECK_GIVE_UP_AFTER` (5 minutes). One loop per token asks, so all of a token's
streams end together. Off by default: with the
value empty nothing changes. An open stream already ended when its token expired (checked on 1.10.0,
`TestNotifications_StreamEndsAtTokenExpiry`); that is unchanged.

Scope: the notification streams, `/notifications` and `/notifications/` (`routeInfo.signInCheck`, pinned by a test).

Tried against a released snowplow 1.12.98 on a test cluster: the open stream ended about 9 s after the end of the sign-in, the reconnect got the 401 with the body equal to the fixture; with snowplow away a new open got 503 with `Retry-After: 5`, the open stream was kept and ended after 299.6 s with "sign-in check unavailable", and opens worked again 3 s after snowplow was back. snowplow's CPU went from 0.002 to 0.010 cores at 17 questions a second (median 1.6 ms, 99th percentile 10.3 ms per answer).

## 2026-12-22 — a tenant sees audit records and events from the creation of its namespace onwards
With RBAC scoping on, a caller who is not allowed everywhere sees the records of each permitted
namespace from that namespace's creation (minus 5 seconds for clock differences) onwards, on
`/audit`, `/events` and the `/notifications` stream. A namespace whose creation time cannot be read
is left out. `NAMESPACE_SINCE` sets a different start for named namespaces. A caller allowed
everywhere is unchanged. `X-Krateo-Event-Scope` is unchanged. The scope is built again at every
resolution (`RBAC_SCOPING_CACHE_TTL`), from the namespace objects listed at that moment.

## 2026-12-19 — `/openapi.json` needs a token
The OpenAPI document was served without credentials in 1.7.0 and 1.8.0. The service is usually
published under one hostname with a route that forwards every path, so the document became
reachable by anyone who could reach `/events`' hostname. It now sits behind the same bearer
check as the data routes: an anonymous `GET` or `HEAD` answers 401, and only `/health` is open.
A client that read the document anonymously must send its token. Test:
`TestOpenAPI_DocumentNeedsAToken`, with the authenticated fetch as its control.

## 2026-12-17 — a token without `exp` is refused, and only RS256 is accepted (plumbing v1.102.0 → v1.144.0)
plumbing's shared validator (`jwtutil.ValidateClaimsWithKeySource`, and `Validate` and
`ValidateWithKeySource`) now refuses a correctly signed token that carries no `exp` claim, as
`ErrTokenInvalid`, which this service answers with 401. Until now such a token was accepted: it
never expires, and a `/notifications` stream opened with one ran until the client closed it.
authn always sets `exp`, so no token it issues is affected; a hand-signed token without `exp`
that worked before gets 401 now.

The validator also accepts RS256 only (plumbing v1.144.0). Until now it accepted any RSA PKCS#1 v1.5
algorithm, so a token authn's key had signed as RS384 or RS512 passed, though the docs said only
RS256; such a token gets 401 now. authn signs RS256, so no token it issues is affected. RSA-PSS,
ECDSA, HMAC and unsigned tokens were refused before and still are.

What changed in this repo: the plumbing pin; `requireBearer` also refuses a verified token whose
`ExpiresAt` is nil, a check that cannot fire with this plumbing and keeps a stream from going
unbounded if a later one stopped requiring `exp`; `handleSSE` always ends the stream at the
token's expiry, and refuses (401) a request that reaches it without one; the OpenAPI
`bearerAuth` description and the docs say so. The other 40 plumbing releases up to v1.143.0 changed nothing this
service calls: of the three plumbing packages it uses (`jwtutil`, `http/response`, `dialguard`
through the JWKS client), only `jwtutil`'s `validate.go` and `create.go` differ. Tests:
`TestRouter_TokenWithoutExpIsRefused` (every protected route, with a future-`exp` control),
`TestValidate_RefusesATokenWithoutExp`, `TestRequireBearer_RefusesATokenWithoutExp`,
`TestNotifications_RefusedWithoutATokenExpiry` and `TestRouter_AcceptedSigningAlgorithms` (RS256 accepted;
RS384, RS512, PS256, ES256, HS256 and none refused); tests that minted an expired token with a negative
`CreateToken` duration now sign one with a past `exp` directly, since `CreateToken` refuses a
duration of zero or less.

## 2026-11-21 — 1.6.0: a stream ends with its token and follows its caller's RBAC
A `/notifications` stream was authorized once, at connect, and then kept that authorization for as
long as it stayed open: past the token's expiry, and past a revoked namespace, until the client
reconnected. A browser tab reconnects often enough for that not to matter; an agent that subscribes
on a user's behalf keeps one stream open for hours.

Now the stream ends at its token's `exp`, with a final `: token expired` comment, and with RBAC
scoping on it re-resolves the caller's scope every `RBAC_SCOPING_CACHE_TTL` and applies it both when
the hub queues a message and when the stream writes it. A revoked namespace stops arriving within at
most twice the TTL. A scope that can no longer be resolved ends the stream with `: scope
unavailable`, failing closed as at connect. Clients reconnect with a current token, as they already
do for any closed stream.

The expiry comes from plumbing's `ValidateClaimsWithKeySource` (plumbing v1.14.0 → v1.102.0), which
verifies a token exactly as `ValidateWithKeySource` and also returns its registered claims, so the
proxy does not parse the token a second time. `stream_lifetime_test.go` covers expiry through the
real router, a live token's stream staying open, a revocation while open, a failing re-resolution,
and a message queued before the scope narrowed.

## 2026-11-11 — 1.5.1: one scope resolution per identity, one deadline per request
In a load test on a production cluster (25 → 50 virtual users sharing 3 identities), 31 `/events` took
11.8–12.8 s at the start of the step, past snowplow's 10 s, so they ended as 499s. ClickHouse
was idle; in one trace the first ClickHouse query started 8.2 s after the request arrived. Two
causes:

- The scope cache had lapsed in an idle gap, and a miss had no single-flight: every request for
  the same identity ran its own resolution (a cluster-wide SubjectAccessReview, a namespace list,
  one SAR per namespace), about 16 identical fan-outs per identity at once.
- The 4 s ClickHouse deadline started after scope resolution, so it was not end-to-end.

Now concurrent misses for the same (user, groups) share one resolution. It runs detached from
any one caller (so one caller leaving does not fail the others), bounded at 30 s, longer than
any request so a slow apiserver still fills the cache for the next one. It is cached only on
success, and each caller stops waiting when its own request does. `/events` has one deadline,
`EVENTS_REQUEST_TIMEOUT` (8 s), covering scope resolution and ClickHouse. The ClickHouse budget
is `EVENTS_QUERY_TIMEOUT` cut to end 100 ms before it. If the deadline passes before the scope
is known, the answer is the existing "deadline before any window finished" one: `200` `[]` with
`X-Events-Status: timeout`. It is never unscoped. `/audit` had the same shape and gets the
same end-to-end deadline, `AUDIT_REQUEST_TIMEOUT` (8 s), where a deadline is still a `500`.

Released together (1.5.1):

- **Spans for scope resolution.** `rbac.scope` (with `sse_proxy.rbac.cache` = `hit`, `miss` or
  `shared`), `rbac.resolve`, and client spans for each `kube.subject_access_review` and
  `kube.list_namespaces`, under the `/events` server span. They carry namespace counts and SAR
  outcomes, never the username, groups or a token.
- **Kube API connection reuse.** The in-cluster client kept the default 2 idle connections per
  host, so most of each 8-way SAR fan-out paid a new TLS handshake. It now keeps 8.

## 2026-11-10 — 1.5.0: /events is bounded, prunable, and answers before its caller gives up
A load test on a production cluster timed out nearly every `/events` read from about 70 req/s of portal
traffic, and surfaced them as snowplow 5xx from about 310 req/s. Two causes:

- A scoped read of a quiet namespace never filled `limit`, so it widened 1h → 24h → unbounded.
  The namespace filter was a JSON extraction over `Body`, which cannot prune, so the last step
  parsed every k8s-events row in the table. Measured per request: 3 queries, 246 granules,
  ~1.47M rows, 1.66 GiB, ~3.7 CPU-s on an idle ClickHouse.
- Nothing bounded the query on the server. 2,438 reads ran past the 10 s at which snowplow had
  given up, up to 64 s, and all of them ran to completion.

Now every read is time-bounded (`?window=`, default and max 168h, `otel_logs`' TTL, on the
primary-key column). A scoped read also filters on `ResourceAttributes['k8s.namespace.name']`,
which a bloom index can prune, and keeps the exact JSON predicate. The same request costs 3
queries, 3 granules, ~46k rows, 22 MiB and ~138 CPU-ms (2 queries and ~76 CPU-ms with a
`window=24h`), with byte-identical rows. A 4 s deadline (`EVENTS_QUERY_TIMEOUT`) answers `200`
with `X-Events-Status: partial|timeout` instead of letting the caller time out. ClickHouse stops
at the same deadline (`max_execution_time`, and cancel-on-close with `readonly=2`).

The proposal defaulted the window to 24h. Diego set it to 168h (2026-11-10), so an `/events`
call without `window` returns what it did before and no consumer changes. It matters: on
a production cluster, a `kube-system`-scoped read had no events in the last 24h and 200 in the last 7 days,
so a 24h default would have turned a full panel into an empty one.

Released together (1.5.0):

- **Composition on each event.** `/events` and the `/notifications` stream add
  `composition: {id, namespace, name}`, from `krateo.io/composition-name` and
  `krateo.io/composition-namespace`, which otel-collector 1.0.8 writes next to
  `krateo.io/composition-id`. The object appears only with an id, and empty name/namespace are
  omitted, so rows from before 1.0.8 give `{id}`. `compositionId` stays.
- **A caller that goes away gets 499, not 500.** It was logged at ERROR as
  `clickhouse query failed` and the server span had status Error. Now it is an INFO
  `caller canceled`, and a 4xx server span is `Unset`. The aborted ClickHouse client span is
  `Unset` too, with `sse_proxy.caller_canceled=true`: otelhttp alone ends it Error
  "context canceled", so the trace read as a backend failure. Our own deadline and real
  ClickHouse failures stay Error.
- **Auth 503s are logged.** An unreachable JWKS or an unknown `kid` answered 503 with no log
  line. Now each logs a WARN with the reason and the `kid` (never the token), at most once a
  minute per reason.
- **`/audit` stops on the server too.** It had its own ClickHouse round trip with none of the
  settings above. It now shares `/events`' round trip (`readonly=2`, cancel-on-close,
  `max_execution_time`) under an 8 s deadline (`AUDIT_QUERY_TIMEOUT`); a deadline is a 500, as
  any failure was.
- **`/audit` returns six fields it always dropped.** `resourceGroup`, `resourceVersion`,
  `resourceName`, `statusCode`, `traceId` and `sessionId` were always empty: their SELECT aliases
  were snake_case (`status_code`, …) and `AuditRecord`'s JSON keys are camelCase, which
  encoding/json does not match. The aliases now equal the keys, and a test keeps them so. On
  a production cluster's newest 200 audit rows the fields now carry values (`statusCode` 200, `traceId`
  175, `resourceName` 195). No consumer depended on the empty values: no RESTAction on a production cluster calls
  sse-proxy's `/audit` (the portal's `audit-records` queries ClickHouse directly), and
  `query_log` holds no sse-proxy audit query since 2026-11-08.

## 2026-11-05 — query-string tokens refused, and CORS preflights answered
`?access_token=` and `?token=` are gone (#40, installer#395). They existed because
`EventSource` cannot set headers, and a token in a URL reaches access logs and spans. A request
carrying either now gets 401 even with valid credentials, and a warning names the parameter.
Removed only after the portal moved to `fetch` with a Bearer header (frontend#501) and every
cluster running this proxy had that frontend.

That move also exposed a gap. A cross-origin `fetch` with `Authorization` needs a preflight,
which this proxy answered with 401, so the bell could not connect on a cluster with no gateway
answering preflights. `withCORS` now answers them first.

## 2026-08-14 — auth hardened to mandatory-by-design (no pass-through, unreleased)

Removed the escape hatch: the proxy now has **no open/pass-through mode**. If no JWKS
source can be resolved — i.e. `URL_AUTHN` **and** `JWT_JWKS_URL` are both empty — it is
a **fatal error at startup** and the process refuses to start rather than serving
unauthenticated. The startup log line is now `auth ENFORCED (RS256/JWKS, mandatory)`.
This supersedes the earlier "enforced by default (fatal only if both empty)" note below:
enforcement is no longer a default you could opt out of by blanking both vars — that
combination is now fail-closed, not open. For a local dev harness, point `URL_AUTHN` /
`JWT_JWKS_URL` at a fake JWKS server instead of trying to disable auth.
`RBAC_SCOPING_ENABLED` stays genuinely opt-in; since auth is always on, it now just
requires the JWKS source to resolve.

## 2026-08-14 — JWT auth migrated to RS256/JWKS against authn (unreleased)

Replaced the original shared-secret HMAC verification with stateless **RS256**
signature verification against authn's **public** key, resolved by the token's `kid`
from authn's **JWKS** endpoint (`<URL_AUTHN>/.well-known/jwks.json`) via
`plumbing/jwtutil.ValidateWithKeySource` — mirroring how snowplow verifies. The proxy
now holds no shared secret and key rotation needs no redeploy; only RS256 is accepted
(HMAC tokens are rejected, closing off algorithm confusion). Config mirrors snowplow:
`URL_AUTHN` (with a cluster-internal default) plus the optional `JWT_JWKS_URL` override
and the `JWT_JWKS_CACHE_TTL` / `JWT_JWKS_MIN_REFRESH_INTERVAL` /
`JWT_JWKS_REQUEST_TIMEOUT` tuning knobs. Auth now **enforces by default** (the
`URL_AUTHN` default always builds a key source); to run open, set both `URL_AUTHN` and
`JWT_JWKS_URL` empty. Errors split cleanly: a token fault is `401`, an unreachable JWKS
endpoint or unknown `kid` is a transient `503`. `RBAC_SCOPING_ENABLED` still requires
auth enabled (now: fatal only if `URL_AUTHN` and `JWT_JWKS_URL` are both empty).

## 2026-08-07 — adopted the Krateo Documentation Standard

This bundle: root `docs/` + `examples/` + thin README, CI-linted. Fixed en route: the
README's dead-org plumbing import path (pre-migration org); `deploy/deployment.yaml`
re-grounded in reality (image `0.1.0` → the published `1.1.2`, a comment pointing at a
never-existing `sse-proxy.yaml` workflow, `replicas: 2` vs the deployed chart's
deliberate single-replica hub, ClickHouse URL/Service type aligned with the deployed
chart). Documented the release gap: `v1.2.0` was a `v`-prefixed tag and shipped no
image, so RBAC scoping and the module-identity migration are on `main` only.

## 2026-08-03/05 — Go module identity migration + shared CI (unreleased)

Module renamed `github.com/krateo-platformops/sse-proxy` (plumbing v1.13.0), the
release workflow re-pointed at the org's shared `component-image-build` (#7), and the
repo tagged `v1.2.0` — which matched no release trigger (the `v` prefix), so no
artifact shipped. Next bare-semver tag releases both this and RBAC scoping.

## 2026-07-20 — server-side RBAC-derived multi-tenant scoping (#6, unreleased)

`RBAC_SCOPING_ENABLED` derives each caller's authorized-namespace set from Kubernetes
RBAC (SubjectAccessReview, fail-closed, 60 s cache) and enforces it in the ClickHouse
queries and at SSE fan-out. Requires JWT auth; ships with the SA RBAC in `deploy/`.

## 2026-06-25 — 1.1.2: gated OTel + structured logging (#4, #5)

Default-off OTel (master gate `OTEL_ENABLED`, per-signal overrides; OTel-Go v1.44):
otelhttp spans, the three `sse_proxy_*` metrics, always-on JSON slog with trace
correlation. `1.1.2` is the image the platform runs today.

## 2026-06-22 — 1.1.1: composition filter keys on `involvedObject.uid` (#3)

Composition event panels were empty because `/events?composition_id=` filtered on
`LogAttributes['krateo.io/composition-id']` — which the collector resolves to the
*owning* composition, and only for pod-associated objects, so it never matches a
top-level composition (e.g. a user blueprint). The filter now keys on the event's own
`involvedObject.uid`. Shipped live with chart 0.1.5.

## 2026-06-22 — 1.1.0: composition topics + snowplow-style JWT auth (#1)

Per-composition SSE topics and server-side `composition_id`/`limit` filtering (bound
ClickHouse parameters), plus opt-in JWT validation identical to snowplow's at the time
(header/cookie/query acceptance for EventSource). The verification mechanism was later
migrated to RS256/JWKS (see the 2026-08-14 entry).

## 2026-06-15 — 1.0.0: split out of `krateo-clickstack`

Extracted from the former multi-image clickstack code repo into a single-image repo on
the canonical Krateo CI; the chart stayed with the observability blueprint in
clickstack-chart. Along the way the deployed chart moved to a **single replica**: each
pod is its own stateful hub+poller, and an L4 LB pins each client to one backend, so a
degraded replica broke a fixed subset of portal bells.
