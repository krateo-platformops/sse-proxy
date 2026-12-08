"""Two-tenant isolation probe for sse-proxy's per-caller event scoping.

Runs inside the probe Job. Standard library only. It:
  1. generates a random password per probe user and stores it in the Secret the
     User names (passwordRef), in this namespace;
  2. logs in through authn (GET /basic/login) as each user and keeps ONLY the
     accessToken (the kubeconfig in .data is dropped unread);
  3. holds each user's /notifications stream open;
  4. creates one Event in each probe namespace carrying a per-run marker;
  5. reports what each stream received as ONE JSON line on stdout.

It never prints a password, a token, a response body or the kubeconfig. Errors
are reported as an exception class or an HTTP status code only.
"""
import base64
import http.client
import json
import os
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
API = "https://kubernetes.default.svc"

AUTHN_URL = os.environ["AUTHN_URL"].rstrip("/")
SSE_URL = os.environ["SSE_PROXY_URL"].rstrip("/")
IDENTITY_NS = os.environ["IDENTITY_NAMESPACE"]
WAIT = int(os.environ.get("WAIT_SECONDS", "120"))
GRACE = int(os.environ.get("GRACE_SECONDS", "30"))
SETTLE = int(os.environ.get("SETTLE_SECONDS", "5"))
LOGIN_TRIES = int(os.environ.get("LOGIN_TRIES", "12"))

USERS = {
    "probe-sse-a": "probe-sse-ns-a",
    "probe-sse-b": "probe-sse-ns-b",
}
RUN_ID = secrets.token_hex(6)
REASON = "SseProbe" + RUN_ID


def log(msg):
    # stderr, never a value that came from a credential
    print(msg, file=sys.stderr, flush=True)


def kube(method, path, body=None):
    """Call the Kubernetes API as the Job's ServiceAccount. Returns the status code."""
    with open(SA_DIR + "/token") as f:
        token = f.read().strip()
    ctx = ssl.create_default_context(cafile=SA_DIR + "/ca.crt")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


def store_password(user):
    """Create (or replace) the user's password Secret with a fresh random password."""
    name = user + "-password"
    password = secrets.token_urlsafe(24)
    path = "/api/v1/namespaces/%s/secrets" % IDENTITY_NS
    body = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": name,
            "namespace": IDENTITY_NS,
            "labels": {"app.kubernetes.io/name": "sse-proxy-probe"},
        },
        "type": "Opaque",
        "stringData": {"password": password},
    }
    code = kube("POST", path, body)
    if code == 409:
        kube("DELETE", path + "/" + name)
        code = kube("POST", path, body)
    if code not in (200, 201):
        raise RuntimeError("password secret for %s: HTTP %s" % (user, code))
    return password


def login(user, password):
    """Return the accessToken only. The kubeconfig in .data is discarded unread."""
    cred = base64.b64encode((user + ":" + password).encode()).decode()
    last = "no attempt"
    for _ in range(LOGIN_TRIES):
        req = urllib.request.Request(AUTHN_URL + "/basic/login")
        req.add_header("Authorization", "Basic " + cred)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                doc = json.loads(resp.read())
                token = doc.get("accessToken")
                doc = None
                if token:
                    return token
                last = "no accessToken in a 200 answer"
        except urllib.error.HTTPError as e:
            last = "HTTP %s" % e.code
        except Exception as e:  # noqa: BLE001 - class name only
            last = type(e).__name__
        time.sleep(5)
    raise RuntimeError("login %s failed: %s" % (user, last))


class Stream(threading.Thread):
    """One /notifications stream for one user."""

    def __init__(self, user, token):
        super().__init__(daemon=True)
        self.user = user
        self.token = token
        self.connected = threading.Event()
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.events = 0
        self.saw_own = False
        self.saw_other = False
        self.status = None
        self.scope = None
        self.ended = None
        self.conn = None

    def run(self):
        u = urllib.parse.urlsplit(SSE_URL)
        cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        try:
            self.conn = cls(u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout=35)
            self.conn.request(
                "GET",
                (u.path or "") + "/notifications",
                headers={"Authorization": "Bearer " + self.token, "Accept": "text/event-stream"},
            )
            resp = self.conn.getresponse()
            self.status = resp.status
            self.scope = resp.getheader("X-Krateo-Event-Scope")
            if resp.status != 200:
                self.ended = "http_%s" % resp.status
                return
            self.connected.set()
            event_name, data = None, []
            while not self.stop.is_set():
                try:
                    raw = resp.readline()
                except TimeoutError:
                    continue
                if not raw:
                    self.ended = "eof"
                    return
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line.startswith(":"):
                    if "token expired" in line or "scope unavailable" in line:
                        self.ended = line[1:].strip().replace(" ", "_")
                    continue
                if line == "":
                    if data:
                        self.handle("\n".join(data))
                    event_name, data = None, []
                elif line.startswith("data:"):
                    data.append(line[5:].lstrip())
                elif line.startswith("event:"):
                    event_name = line[6:].strip()
            _ = event_name
        except Exception as e:  # noqa: BLE001 - class name only
            if not self.stop.is_set():
                self.ended = type(e).__name__
        finally:
            self.connected.set()  # unblock the main thread; status says what happened

    def handle(self, payload):
        try:
            evt = json.loads(payload)
        except ValueError:
            return
        reason = evt.get("reason", "") if isinstance(evt, dict) else ""
        message = evt.get("message", "") if isinstance(evt, dict) else ""
        with self.lock:
            self.events += 1
            if reason == REASON:
                for other in USERS:
                    if "owner=" + other + ";" in message:
                        if other == self.user:
                            self.saw_own = True
                        else:
                            self.saw_other = True

    def snapshot(self):
        with self.lock:
            return {
                "run_id": RUN_ID,
                "saw_own": self.saw_own,
                "saw_other": self.saw_other,
                "events_seen_count": self.events,
                "stream_http_status": self.status,
                "scope_header": self.scope,
                "stream_ended": self.ended,
            }


def write_event(user, ns):
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    body = {
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {"generateName": "probe-sse-", "namespace": ns},
        "involvedObject": {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "name": "probe-sse-subject",
            "namespace": ns,
        },
        "reason": REASON,
        "message": "sse-proxy probe run %s owner=%s; namespace=%s" % (RUN_ID, user, ns),
        "type": "Normal",
        "source": {"component": "sse-proxy-probe"},
        "firstTimestamp": now,
        "lastTimestamp": now,
        "count": 1,
    }
    code = kube("POST", "/api/v1/namespaces/%s/events" % ns, body)
    if code not in (200, 201):
        raise RuntimeError("event in %s: HTTP %s" % (ns, code))


def verdict(streams, outcome, note=None):
    users = {u: s.snapshot() for u, s in streams.items()}
    doc = {"verdict": outcome, "run_id": RUN_ID, "wait_seconds": WAIT, "grace_seconds": GRACE, "users": users}
    if note:
        doc["note"] = note
    print(json.dumps(doc, sort_keys=True), flush=True)


def main():
    streams = {}
    try:
        tokens = {}
        for user in USERS:
            tokens[user] = login(user, store_password(user))
        for user in USERS:
            streams[user] = Stream(user, tokens.pop(user))
            streams[user].start()
        for s in streams.values():
            s.connected.wait(60)
        if any(s.status != 200 for s in streams.values()):
            verdict(streams, "INCONCLUSIVE", "a stream did not open (see stream_http_status / stream_ended)")
            return 2
        log("both streams open; settling %ss" % SETTLE)
        time.sleep(SETTLE)
        for user, ns in USERS.items():
            write_event(user, ns)
        log("events written; waiting up to %ss" % WAIT)

        deadline = time.time() + WAIT
        both_at = None
        while time.time() < deadline:
            snaps = [s.snapshot() for s in streams.values()]
            if any(s["saw_other"] for s in snaps):
                break  # a leak is final; no need to wait
            if all(s["saw_own"] for s in snaps):
                both_at = both_at or time.time()
                if time.time() - both_at >= GRACE:
                    break
            if any(s["stream_ended"] for s in snaps) and not all(s["saw_own"] for s in snaps):
                break
            time.sleep(1)

        snaps = {u: s.snapshot() for u, s in streams.items()}
        if any(s["saw_other"] for s in snaps.values()):
            verdict(streams, "FAIL", "a user received the other user's event")
            return 1
        if all(s["saw_own"] for s in snaps.values()):
            verdict(streams, "PASS")
            return 0
        verdict(
            streams,
            "INCONCLUSIVE",
            "a user never saw its own event: ingestion latency or a stream failure, not evidence of isolation",
        )
        return 2
    except Exception as e:  # noqa: BLE001 - class name and our own message only
        verdict(streams, "ERROR", "%s: %s" % (type(e).__name__, e))
        return 3
    finally:
        for s in streams.values():
            s.stop.set()
            try:
                if s.conn:
                    s.conn.close()
            except Exception:  # noqa: BLE001
                pass


if __name__ == "__main__":
    sys.exit(main())
