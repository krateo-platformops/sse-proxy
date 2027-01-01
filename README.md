# sse-proxy

Stateful in-memory **Server-Sent-Events hub** for the Krateo portal notifications/events
bell: it polls ClickHouse for new Kubernetes events and pushes them to connected browsers.

## What is this

A single-binary Go service (stdlib HTTP + one Krateo dependency): each pod runs a
ClickHouse poller and an SSE fan-out hub. The portal's events bell opens
`GET /notifications` (SSE) and fetches history from `GET /events` (JSON), which can be
filtered by composition, reason and object. This is the
**source repo** — it ships only the image `ghcr.io/krateo-platformops/sse-proxy`; the
deployed Helm chart lives in
[`clickstack-chart`](https://github.com/krateo-platformops/clickstack-chart)
(`charts/krateo-sse-proxy`). Full picture: [docs/index.md](docs/index.md).

## Install

Normally installed by the **Krateo installer** as part of the observability
(clickstack) blueprint — the `krateo-sse-proxy` chart is reconciled as a Composition.
Standalone of the installer, the same chart installs directly:

```sh
helm install sse-proxy oci://ghcr.io/krateo-platformops/charts/krateo-sse-proxy \
  --version 0.1.6 --namespace krateo-system
```

Details (installer path, standalone manifest, local run): [docs/usage.md](docs/usage.md).

## Configure

Everything is env vars — see [docs/configuration.md](docs/configuration.md). Most used:

| Var | Default | Effect |
|---|---|---|
| `CLICKHOUSE_URL` | in-cluster ClickHouse | where events are polled from |
| `URL_AUTHN` | authn in `krateo-system` | authn's base URL; the JWKS public-key set is derived from it and used to verify caller JWTs (RS256). Auth is **mandatory** — there is no open/pass-through mode. If `URL_AUTHN` and `JWT_JWKS_URL` are **both** empty the proxy refuses to start (fail-closed); for a local dev harness point them at a fake JWKS server |
| `RBAC_SCOPING_ENABLED` | `false` | opt-in server-side per-tenant namespace scoping (requires the JWKS source to resolve; on `main`, not yet in a published image) |
| `SIGN_IN_CHECK_URL` | empty (off) | opt-in: the person's own token is shown to this one address for every route that takes a token, so tokens issued before the person's sign-out stop working, and their notification streams end, soon after it; see [configuration](docs/configuration.md#sign-in-check-signingo--opt-in-off-by-default). Where network rules are enforced, sse-proxy needs a way out to that address and the one that answers needs a way in from sse-proxy |

## OpenAPI

`GET /openapi.json` returns an OpenAPI 3.1 description of every route: `/events`, `/audit`,
`/notifications` (a `text/event-stream`), `/health` and the document itself, with their
parameters, response shapes and the authentication each one enforces. Every route but `/health`,
the document included, takes an authn-issued RS256 JWT as `Authorization: Bearer <jwt>` or in
the session cookie. `openapi_test.go` fails when the
registered routes and the document differ.

```sh
curl -s -H "Authorization: Bearer $TOKEN" http://<sse-proxy>/openapi.json | jq '.paths | keys'
```

## Examples

- [examples/events-snapshot](examples/events-snapshot) — fetch the recent-events JSON
  snapshot from inside the cluster (a one-shot Job).
- [examples/notifications-stream](examples/notifications-stream) — subscribe to the live
  SSE stream and print the raw frames (a one-shot Job).

## Docs

- [docs/index.md](docs/index.md) — the map
- [docs/overview.md](docs/overview.md) — what it does and how it works
- [docs/usage.md](docs/usage.md) — how it is installed / consumed
- [docs/configuration.md](docs/configuration.md) — the whole config surface
- [docs/api.md](docs/api.md) — the HTTP/SSE contract
- [docs/examples.md](docs/examples.md) — examples index
- [docs/release.md](docs/release.md) — how a release ships
- [docs/log.md](docs/log.md) — curated history

## Develop & release

`go test ./...` (pure stdlib tests; the RBAC tests fake the Kubernetes API via
`KUBERNETES_API_URL`). Tag bare semver `X.Y.Z` — **no `v` prefix**, a `v`-tag ships
nothing — to build + push the multi-arch image. Runbook: [docs/release.md](docs/release.md).
