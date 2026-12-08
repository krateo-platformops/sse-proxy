#!/usr/bin/env bash
# Two-tenant isolation probe for sse-proxy's per-caller event scoping.
#
#   run.sh apply     create namespaces, RBAC, users, config and the probe Job
#   run.sh verdict   wait for the Job and print its one-line JSON verdict
#   run.sh teardown  remove everything, in the order the README explains
#   run.sh verify    check that everything is gone
#
# Nothing here has a default cluster: CONTEXT is required and every kubectl call
# carries it. Read README.md before running anything.
#
# Variables
#   CONTEXT                          required, no default: the kubectl context
#   CONFIRM_APPLY=yes                required by `apply`
#   SSE_PROXY_URL                    default http://krateo-sse-proxy.krateo-system.svc:8080
#                                    (chart krateo-sse-proxy, Service port 8080; the
#                                    Service name is <release>-krateo-sse-proxy unless the
#                                    release name already contains it; check yours)
#   AUTHN_URL                        default http://authn.krateo-system.svc.cluster.local:8082
#   WAIT_SECONDS / GRACE_SECONDS     default 120 / 30 (see README, "Ingestion wait")
#   CONFIRM_CLIENTCONFIG_DELETE=yes  lets `teardown` delete the two <user>-clientconfig
#                                    Secrets; without it that step and the one after it
#                                    are skipped
#   LEDGER_NAMESPACE                 required by `verify`: namespace of the ConfigMaps
#                                    trial-ledger and tenant-plans.
#                                    TODO(owner): fill in; this script does not look it up.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

IDENTITY_NS="krateo-system" # authn looks Users up in its own namespace; manifests/ hardcodes it too
USERS=(probe-sse-a probe-sse-b)
PROBE_NAMESPACES=(probe-sse-ns-a probe-sse-ns-b)
JOB="probe-sse-run"

SSE_PROXY_URL="${SSE_PROXY_URL:-http://krateo-sse-proxy.krateo-system.svc:8080}"
AUTHN_URL="${AUTHN_URL:-http://authn.krateo-system.svc.cluster.local:8082}"
WAIT_SECONDS="${WAIT_SECONDS:-120}"
GRACE_SECONDS="${GRACE_SECONDS:-30}"

LAYOUTS_NS="krateo-user-layouts" # per-user dashboard layouts; absent on some clusters

# layout_name <username>: the name the layout policy gives a person's objects,
# dashboard-<first 16 hex of sha256(username)>, from the exact username.
layout_name() {
  local h
  if command -v shasum >/dev/null 2>&1; then
    h="$(printf %s "$1" | shasum -a 256 | cut -c1-16)"
  else
    h="$(printf %s "$1" | sha256sum | cut -c1-16)"
  fi
  printf 'dashboard-%s\n' "$h"
}

# Unit check: fail loudly if the hash is computed differently than expected.
[ "$(layout_name probe-sse-a)" = dashboard-c23ac0fdf6c89ed8 ] &&
  [ "$(layout_name probe-sse-b)" = dashboard-6f2d2229deff331b ] || {
  printf '%s\n' "layout_name self-check failed" >&2
  exit 70
}

# layouts_ns_exists: 0 if the layouts namespace exists, 1 if NotFound; anything
# else is an error (exit), never read as "absent".
layouts_ns_exists() {
  local out
  if out="$(k get namespace "${LAYOUTS_NS:?}" -o name 2>&1)"; then
    return 0
  elif printf '%s' "$out" | grep -q NotFound; then
    return 1
  fi
  log "could not check namespace $LAYOUTS_NS (not a NotFound answer)"
  exit 3
}

k() { kubectl --context "${CONTEXT:?set CONTEXT to the kubectl context to use (no default)}" "$@"; }

log() { printf '%s\n' "$*" >&2; }

cmd_apply() {
  : "${CONFIRM_APPLY:?set CONFIRM_APPLY=yes to apply (this creates users, RBAC and a Job on \$CONTEXT)}"
  [ "$CONFIRM_APPLY" = yes ] || { log "CONFIRM_APPLY must be yes"; exit 2; }
  : "${CONTEXT:?}"

  k apply -f "$HERE/manifests/00-namespaces.yaml"
  k apply -f "$HERE/manifests/10-probe-rbac.yaml"
  k apply -f "$HERE/manifests/20-users.yaml"
  k apply -f "$HERE/manifests/30-seed-rbac.yaml"

  # Client-side render, applied to the cluster; the script is data, not an image layer.
  k -n "$IDENTITY_NS" create configmap probe-sse-script \
    --from-file=probe.py="$HERE/manifests/probe.py" --dry-run=client -o yaml | k apply -f -
  k -n "$IDENTITY_NS" create configmap probe-sse-config \
    --from-literal=AUTHN_URL="$AUTHN_URL" \
    --from-literal=SSE_PROXY_URL="$SSE_PROXY_URL" \
    --from-literal=IDENTITY_NAMESPACE="$IDENTITY_NS" \
    --from-literal=WAIT_SECONDS="$WAIT_SECONDS" \
    --from-literal=GRACE_SECONDS="$GRACE_SECONDS" \
    --dry-run=client -o yaml | k apply -f -

  # A Job's pod template is immutable: a re-run replaces it.
  k -n "${IDENTITY_NS:?}" delete job "${JOB:?}" --ignore-not-found --wait=true
  k apply -f "$HERE/manifests/40-job.yaml"
  log "applied; now: run.sh verdict"
}

cmd_verdict() {
  : "${CONTEXT:?}"
  local deadline=$((SECONDS + WAIT_SECONDS + GRACE_SECONDS + 300))
  local ok failed
  while :; do
    ok="$(k -n "$IDENTITY_NS" get job "$JOB" -o jsonpath='{.status.succeeded}' 2>/dev/null || true)"
    failed="$(k -n "$IDENTITY_NS" get job "$JOB" -o jsonpath='{.status.failed}' 2>/dev/null || true)"
    if [ -n "$ok" ] || [ -n "$failed" ]; then break; fi
    if [ "$SECONDS" -ge "$deadline" ]; then log "Job did not finish in time"; exit 3; fi
    sleep 5
  done
  # The Job logs the verdict as its one line starting with "{". Logs hold no
  # password, token or kubeconfig; stderr progress lines are not JSON.
  local line
  line="$(k -n "$IDENTITY_NS" logs "job/$JOB" 2>/dev/null | grep '^{' | tail -n 1 || true)"
  if [ -z "$line" ]; then log "no verdict line in the Job's logs"; exit 3; fi
  printf '%s\n' "$line"
  case "$(printf '%s' "$line" | python3 -c 'import sys,json;print(json.load(sys.stdin)["verdict"])')" in
    PASS) exit 0 ;;
    FAIL) exit 1 ;;
    INCONCLUSIVE) exit 2 ;;
    *) exit 3 ;;
  esac
}

# Teardown order matters: authn's policies regenerate tenant-<user> while the
# clientconfig Secret exists, and a Role in krateo-system lets the Job's account
# create Secrets. See README.md, "Teardown".
cmd_teardown() {
  : "${CONTEXT:?}"
  local u ns kind

  # a. the Job, then the probe namespaces
  k -n "${IDENTITY_NS:?}" delete job "${JOB:?}" --ignore-not-found --wait=true
  for ns in "${PROBE_NAMESPACES[@]}"; do
    k delete namespace "${ns:?}" --ignore-not-found --wait=false
  done

  # b. identity objects: the User CRs first, then their password Secrets, then the
  #    probe's own ServiceAccount, Role and RoleBinding (and its two ConfigMaps)
  for u in "${USERS[@]}"; do
    k -n "$IDENTITY_NS" delete users.basic.authn.krateo.io "${u:?}" --ignore-not-found
  done
  for u in "${USERS[@]}"; do
    k -n "$IDENTITY_NS" delete secret "${u:?}-password" --ignore-not-found
  done
  k -n "$IDENTITY_NS" delete rolebinding probe-sse-runner --ignore-not-found
  k -n "$IDENTITY_NS" delete role probe-sse-runner --ignore-not-found
  k -n "$IDENTITY_NS" delete serviceaccount probe-sse-runner --ignore-not-found
  k -n "$IDENTITY_NS" delete configmap probe-sse-config probe-sse-script --ignore-not-found

  # c. the clientconfig Secrets authn wrote at first login, BY NAME, never read.
  #    Separate approval: runs only with CONFIRM_CLIENTCONFIG_DELETE=yes.
  if [ "${CONFIRM_CLIENTCONFIG_DELETE:-}" = yes ]; then
    for u in "${USERS[@]}"; do
      k -n "$IDENTITY_NS" delete secret "${u:?}-clientconfig" --ignore-not-found
    done

    # c2. CONDITIONAL: per-user dashboard layouts. The layout policy never removes
    #     a person's objects (synchronize: false, orphan on delete), so if the
    #     namespace exists, delete the ConfigMap, Role and RoleBinding named
    #     dashboard-<hash> for each probe user, BY NAME.
    if layouts_ns_exists; then
      for u in "${USERS[@]}"; do
        local lname
        lname="$(layout_name "$u")"
        for kind in configmap role rolebinding; do
          k -n "${LAYOUTS_NS:?}" delete "$kind" "${lname:?}" --ignore-not-found
        done
      done
    else
      log "c2: namespace $LAYOUTS_NS does not exist; layout cleanup skipped"
    fi

    # d. the generated tenant namespaces. They are normally Terminating by now
    #    (the policy's trigger is gone); delete by name if they are not. Never
    #    touch a ClusterPolicy or GeneratingPolicy.
    for u in "${USERS[@]}"; do
      local phase
      phase="$(k get namespace "tenant-${u:?}" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
      if [ -z "$phase" ]; then
        log "tenant-$u: NotFound"
      elif [ "$phase" = Terminating ]; then
        log "tenant-$u: Terminating"
      else
        k delete namespace "tenant-${u:?}" --ignore-not-found --wait=false
      fi
    done
  else
    log "SKIPPED step c (clientconfig Secrets), the layout cleanup and step d (tenant namespaces):"
    log "  CONFIRM_CLIENTCONFIG_DELETE=yes was not set. The two probe-sse-*-clientconfig"
    log "  Secrets and the tenant-probe-sse-* namespaces are still on \$CONTEXT; the"
    log "  policy would regenerate a tenant namespace deleted before its clientconfig."
  fi
  log "teardown issued; now: run.sh verify"
}

ns_gone() { # ns_gone <name>: wait out Terminating, succeed only on NotFound
  local name="$1" out end=$((SECONDS + 240))
  while :; do
    if out="$(k get namespace "${name:?}" -o name 2>&1)"; then
      [ "$SECONDS" -ge "$end" ] && { log "$name: still present ($(k get namespace "$name" -o jsonpath='{.status.phase}' 2>/dev/null))"; return 1; }
      sleep 5
    elif printf '%s' "$out" | grep -q NotFound; then
      log "$name: NotFound"
      return 0
    else
      log "$name: could not be checked (not a NotFound answer)"
      return 1
    fi
  done
}

cmd_verify() {
  : "${CONTEXT:?}"
  : "${LEDGER_NAMESPACE:?set LEDGER_NAMESPACE (TODO(owner): the namespace of ConfigMaps trial-ledger and tenant-plans)}"
  local rc=0 u ns cm out kind lname errf
  errf="$(mktemp)"
  for ns in "tenant-${USERS[0]}" "tenant-${USERS[1]}" "${PROBE_NAMESPACES[@]}"; do
    ns_gone "$ns" || rc=1
  done
  # Layout objects: only when the namespace exists.
  if layouts_ns_exists; then
    for u in "${USERS[@]}"; do
      lname="$(layout_name "$u")"
      for kind in configmap role rolebinding; do
        if k -n "${LAYOUTS_NS:?}" get "$kind" "${lname:?}" -o name >/dev/null 2>"$errf"; then
          log "$LAYOUTS_NS/$kind/$lname: STILL PRESENT"
          rc=1
        elif grep -q NotFound "$errf"; then
          log "$LAYOUTS_NS/$kind/$lname: NotFound"
        else
          log "$LAYOUTS_NS/$kind/$lname: could not be checked"
          rc=1
        fi
      done
    done
  else
    log "$LAYOUTS_NS: namespace absent (no layout objects to check)"
  fi
  rm -f "$errf"
  # The ConfigMaps' contents are never printed: only whether a probe name appears.
  for cm in trial-ledger tenant-plans; do
    if out="$(k -n "${LEDGER_NAMESPACE:?}" get configmap "${cm:?}" -o jsonpath='{.data}' 2>&1)"; then
      for u in "${USERS[@]}"; do
        if printf '%s' "$out" | grep -q -- "$u"; then
          log "$cm: $u APPEARS"
          rc=1
        else
          log "$cm: $u absent"
        fi
      done
    elif printf '%s' "$out" | grep -q NotFound; then
      log "$cm: ConfigMap not found in $LEDGER_NAMESPACE (nothing to check)"
    else
      log "$cm: could not be read"
      rc=1
    fi
  done
  if [ "$rc" -eq 0 ]; then log "verify: clean"; else log "verify: NOT clean"; fi
  exit "$rc"
}

case "${1:-}" in
  apply) cmd_apply ;;
  verdict) cmd_verdict ;;
  teardown) cmd_teardown ;;
  verify) cmd_verify ;;
  *) log "usage: CONTEXT=<ctx> $0 apply|verdict|teardown|verify"; exit 64 ;;
esac
