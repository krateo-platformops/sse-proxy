# Two-tenant isolation probe for sse-proxy

A re-runnable probe for per-caller event scoping on `/notifications`
(sse-proxy#29). It is a draft for review: nothing here has been applied to any
cluster, and nothing in this directory does anything until someone runs
`run.sh apply` with `CONFIRM_APPLY=yes`.

## What it proves

Two disposable, non-admin users, `probe-sse-a` and `probe-sse-b`, each hold
`/notifications` open. One Kubernetes Event is written in each user's own probe
namespace (`probe-sse-ns-a`, `probe-sse-ns-b`). User A must receive A's event and
not B's, and B the reverse. Then everything is torn down and checked gone.

Each user is granted `list events` in its own probe namespace and nothing else, and
has **no groups**: a group mapped to an admin role would give the user a
cluster-wide `list events`, sse-proxy would resolve it as unscoped, and the result
would mean nothing. The `tenant-<user>` namespaces that authn's policies generate on
first login carry no events grant, so the probe RoleBindings are what make the test
meaningful.

Verdict (one JSON line from the Job, also printed by `run.sh verdict`):

| verdict | meaning | exit code of `run.sh verdict` |
|---|---|---|
| `PASS` | both users saw their own event and neither saw the other's | 0 |
| `FAIL` | a user saw the other user's event (final, even if it never saw its own) | 1 |
| `INCONCLUSIVE` | a stream did not open, or a user never saw its own event | 2 |
| `ERROR` | the probe itself failed before it could judge (login, API call) | 3 |

`INCONCLUSIVE` is deliberately separate: a user that sees nothing could be isolated
or could be waiting on ingestion, and a timeout must never read as isolation. Per
user the verdict carries `saw_own`, `saw_other`, `events_seen_count` (every event
frame the stream delivered), `run_id`, the `X-Krateo-Event-Scope` header sse-proxy
announced, and how the stream ended. A healthy scoped user shows its own namespace
in `scope_header`; `*` means sse-proxy resolved it as unscoped.

## How it works

1. `run.sh apply` creates the probe namespaces, the per-namespace Roles and
   RoleBindings, the two `User` CRs, a ServiceAccount and Role for the Job, two
   ConfigMaps (the script and its settings) and the Job.
2. The Job (`manifests/probe.py`, standard library only) generates a random
   password for each user **inside the pod**, stores it in the Secret the User's
   `passwordRef` names, and logs in with `GET /basic/login`. It keeps only
   `.accessToken`; the kubeconfig in `.data` is dropped unread. It never prints a
   password, a token or a response body.
3. It opens both streams, waits until both are open, settles for 5 s, then creates
   one Event in each probe namespace. The Event's `reason` is `SseProbe<run id>` and
   its `message` names the owner (`owner=probe-sse-a;`), so each frame can be
   attributed. `involvedObject.namespace` is set to the probe namespace, because
   that is the field sse-proxy scopes on (`row.ObjNamespace`, from
   `involvedObject.namespace`).
4. It watches both streams and prints the verdict.

## Prerequisites

- sse-proxy running with `RBAC_SCOPING_ENABLED=true`: chart `krateo-sse-proxy`
  0.1.31 or later (on by default), or `rbacScoping.enabled=true` on an older one.
  Without it every caller sees every namespace and the probe will report `FAIL`.
- authn with the basic strategy and the `basic.authn.krateo.io` CRD, in
  `krateo-system` (the probe's Users must be in authn's own namespace).
- The event collector must be writing Kubernetes Events into ClickHouse for the
  probe namespaces (sse-proxy only reads ClickHouse).
- No NetworkPolicy blocking the Job (namespace `krateo-system`) from authn and
  sse-proxy.
- kubectl and python3 on the machine running `run.sh`.

## Running it

```sh
export CONTEXT=<kubectl context>            # required; no default
export SSE_PROXY_URL=http://<service>.<ns>.svc:8080   # check the Service name
export CONFIRM_APPLY=yes
./run.sh apply
./run.sh verdict
# teardown; the clientconfig step needs its own, separate go-ahead:
./run.sh teardown
CONFIRM_CLIENTCONFIG_DELETE=yes ./run.sh teardown
./run.sh verify    # LEDGER_NAMESPACE defaults to krateo-system; set it to override
```

`SSE_PROXY_URL` defaults to `http://krateo-sse-proxy.krateo-system.svc:8080`. The
chart's Service is named `<release>-krateo-sse-proxy`, or just the release name when
the release name already contains `krateo-sse-proxy`, on port 8080
(`service.port`). Confirm yours. `AUTHN_URL` defaults to
`http://authn.krateo-system.svc.cluster.local:8082`, sse-proxy's own default for
`URL_AUTHN`.

Re-running is safe: the Job is replaced and the Job regenerates each password
(an existing password Secret is deleted and recreated).

## Ingestion wait

An Event takes this path before a stream can show it: API server, the collector's
watch, ClickHouse, then sse-proxy's poller, which queries ClickHouse every **3 s**
(fixed in `main.go`, `time.NewTicker(3 * time.Second)`; not configurable) for rows
whose timestamp is at or after the last-seen second plus one. Of that, only the 3 s
poll and one second of timestamp granularity are in this repo; the collector's
batching and the ClickHouse insert are not, and are assumed to take well under 30 s.

The probe therefore waits **up to 120 s** (`WAIT_SECONDS`) for both users to see
their own event, which is about four times that estimate. Once both have, it keeps
listening a further **30 s** (`GRACE_SECONDS`, ten poll cycles) so a leaked event
that arrives a poll later still counts. A leak ends the wait at once. If a run is
`INCONCLUSIVE` on a slow cluster, raise `WAIT_SECONDS` and run again rather than
reading it as isolation. A stream also ends when its token expires; a Job that
needs more than the token's lifetime will report `INCONCLUSIVE` with
`stream_ended` set.

## Teardown, and why the order matters

`run.sh teardown` does these in order:

1. Delete the probe Job, then `probe-sse-ns-a` and `probe-sse-ns-b`.
2. Delete the `User` CRs `probe-sse-a` and `probe-sse-b` first among the identity
   objects, then their password Secrets, then the Job's RoleBinding, Role and
   ServiceAccount (and its two ConfigMaps). The Users go first so no login can happen
   while their Secrets are being removed; the Role goes last-ish but before the run
   ends so it does not outlive it.
3. **Only with `CONFIRM_CLIENTCONFIG_DELETE=yes`:** delete
   `probe-sse-a-clientconfig` and `probe-sse-b-clientconfig` in `krateo-system` by
   name. They are written by a successful login, are never read by this probe, and
   deleting the User does **not** delete them. This is a separate step because it
   removes credential material that authn created, and it needs its own approval.
4. Also only after step 3, and only when the namespace `krateo-user-layouts`
   exists (checked with `kubectl get namespace`; NotFound skips the step): delete,
   by name in `krateo-user-layouts`, the ConfigMap, Role and RoleBinding named
   `dashboard-<first 16 hex of sha256(username)>` for each probe user. The layout
   policy never removes a person's objects (synchronize false, orphan on delete), so
   they would otherwise stay. `run.sh` computes the hash from the exact username and
   checks it at start-up. The six objects are:
   - `dashboard-c23ac0fdf6c89ed8` (ConfigMap, Role, RoleBinding) for `probe-sse-a`
   - `dashboard-6f2d2229deff331b` (ConfigMap, Role, RoleBinding) for `probe-sse-b`
5. Also only after step 3: if `tenant-probe-sse-a` / `-b` are not already
   Terminating or gone, delete them by name. A generating policy creates the tenant
   namespace, Role, RoleBinding, LimitRange and ResourceQuota (synchronize) from the
   clientconfig, so a tenant namespace deleted while its clientconfig still exists
   is regenerated. This is why the steps after 3 are skipped together when the flag is
   unset.

`run.sh verify` also checks that those six objects return NotFound when
`krateo-user-layouts` exists. It then checks that `tenant-probe-sse-a`, `tenant-probe-sse-b`,
`probe-sse-ns-a` and `probe-sse-ns-b` all return NotFound (it waits out
Terminating, up to four minutes each), and that neither user name appears in the
ConfigMaps `trial-ledger` and `tenant-plans` in `$LEDGER_NAMESPACE` (default `krateo-system`). It prints only
yes or no for the ConfigMaps, never their contents.

## The Job's Role, and its limit

The Job's ServiceAccount needs to create the two password Secrets in `krateo-system`.
Kubernetes cannot restrict `create` by `resourceNames`, so while its Role exists the
account can create **any** Secret in `krateo-system`; `get` and `delete` are limited
to the two password Secrets by name. The Role is created by `apply` and deleted by
`teardown`; do not leave it in place between runs.

## What never to do

- Never apply the manifests by hand, or run anything here against a cluster whose
  owner has not agreed to it. `run.sh` has no default context for this reason.
- Never give the probe users a group, or bind them cluster-wide: that voids the
  isolation result.
- Never read, print, log or store a `*-clientconfig` Secret, the `.data` of a login
  answer, a password or a token. The probe is written so it never has to.
- Never delete a `tenant-probe-sse-*` namespace before its clientconfig, and never
  touch the ClusterPolicy or GeneratingPolicy that generates them.
- Never run the clientconfig step (`CONFIRM_CLIENTCONFIG_DELETE=yes`) without that
  separate approval.

## Image

The Job runs `docker.io/library/python:3.13-alpine`, pinned by the multi-arch index
digest `sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5`.
The digest came from an anonymous HEAD request to Docker Hub's registry manifest
endpoint for the tag `3.13-alpine` (response header `Docker-Content-Digest`), without
pulling the image. Re-resolve it when the tag is bumped; the digest moves whenever
the tag is rebuilt.

## Checks done without a cluster

`bash -n run.sh`, `shellcheck run.sh`, and every manifest parsed with a YAML loader.
`kubectl apply --dry-run=client` needs API discovery for the `User` kind and so was
not used. `probe.py`'s stream parser was exercised against a local fake SSE server.
