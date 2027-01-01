package main

import (
	"fmt"
	"net/http"
	"strings"
)

// openAPIDocumentTemplate is the OpenAPI 3.1 description of every route newRouter registers,
// served at GET /openapi.json. It describes what the code does today.
// openapi_test.go fails when this table and the registered routes differ, or when a
// route's declared security differs from whether it sits behind requireBearer.
//
// It is a Go constant rather than an embedded file because the Dockerfile copies only
// *.go into the build context.
const openAPIDocumentTemplate = `{
  "openapi": "3.1.0",
  "info": {
    "title": "sse-proxy",
    "version": "1.0.0",
    "description": "Kubernetes events from ClickHouse for the Krateo portal: a JSON snapshot (/events), a live Server-Sent-Events stream (/notifications) and the audit trail (/audit). Only GET is documented: the routes do not restrict the method. Every route except /health and /openapi.json requires a JWT issued by authn, sent as 'Authorization: Bearer <jwt>' or in the session cookie. A token in the query string (access_token or token) is refused with 401 even next to valid credentials. CORS: every response carries 'Access-Control-Allow-Origin: *' and a preflight (OPTIONS with Access-Control-Request-Method) is answered 204 before authentication; credentials are never allowed cross-origin. The 'version' field is the version of this description, not of the service."
  },
  "servers": [{ "url": "/" }],
  "security": [{ "bearerAuth": [] }, { "sessionCookie": [] }],
  "paths": {
    "/events": {
      "get": {
        "operationId": "getEvents",
        "summary": "Recent Kubernetes events as a JSON snapshot, newest first",
        "description": "With RBAC scoping on (RBAC_SCOPING_ENABLED) rows are limited to the caller's authorized namespaces; an empty scope answers [] without a ClickHouse round trip. A request that passes its deadline answers 200 with X-Events-Status partial or timeout rather than an error. The deadline passing during scope resolution answers 200 [] with X-Events-Status timeout.",
        "parameters": [
          { "name": "composition_id", "in": "query", "required": false, "description": "Only events of this composition, and of the resources it manages. Must be an RFC 4122 UUID, else 400.", "schema": { "type": "string", "format": "uuid" } },
          { "name": "reason", "in": "query", "required": false, "description": "Only events with exactly this reason. At most 128 bytes of UTF-8 without control characters, else 400.", "schema": { "type": "string", "maxLength": 128 } },
          { "name": "involved_object_uid", "in": "query", "required": false, "description": "Only events about the object with this uid (involvedObject.uid). Must be an RFC 4122 UUID, else 400.", "schema": { "type": "string", "format": "uuid" } },
          { "name": "limit", "in": "query", "required": false, "description": "Maximum rows. Out-of-range or unparseable values fall back to 200.", "schema": { "type": "integer", "minimum": 1, "maximum": 200, "default": 200 } },
          { "name": "window", "in": "query", "required": false, "description": "How far back to look, as a Go duration (for example 6h or 90m). Default EVENTS_DEFAULT_WINDOW (168h), clamped to EVENTS_MAX_WINDOW (168h). Unparseable or non-positive answers 400.", "schema": { "type": "string", "examples": ["6h", "90m"] } }
        ],
        "responses": {
          "200": {
            "description": "A JSON array of events, possibly empty.",
            "headers": {
              "X-Events-Status": { "description": "complete: the full answer for the window. partial: the deadline passed after a narrower window finished, and the body is the full answer for that narrower window. timeout: the deadline passed before any window finished, and the body is [].", "schema": { "type": "string", "enum": ["complete", "partial", "timeout"] } },
              "X-Events-Window": { "description": "Seconds the body is a complete answer for; 0 when X-Events-Status is timeout.", "schema": { "type": "integer", "minimum": 0 } }
            },
            "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/SSEK8sEvent" } } } }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "499": { "$ref": "#/components/responses/CallerClosed" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "503": { "$ref": "#/components/responses/KeyUnavailable" }
        }
      }
    },
    "/audit": {
      "get": {
        "operationId": "getAudit",
        "summary": "Recent audit records as a JSON array, newest first",
        "description": "Always scoped to the caller's authorized namespaces; cluster-scoped records (empty namespace) are visible only to a caller whose scope is unrestricted. When the server runs without RBAC scoping it refuses with 503 and reason RBACScopingDisabled rather than serve every namespace. There is no partial answer: a deadline is a 500.",
        "parameters": [
          { "name": "limit", "in": "query", "required": false, "description": "Maximum rows. Out-of-range or unparseable values fall back to 200.", "schema": { "type": "integer", "minimum": 1, "maximum": 200, "default": 200 } }
        ],
        "responses": {
          "200": {
            "description": "A JSON array of audit records, possibly empty.",
            "headers": { "X-Krateo-Event-Scope": { "$ref": "#/components/headers/XKrateoEventScope" } },
            "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/AuditRecord" } } } }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "499": { "$ref": "#/components/responses/CallerClosed" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "503": {
            "description": "Either authn's signing key is unavailable or the optional sign-in check gave no clear answer or says that the person is blocked (a Status body), or the server runs without RBAC scoping (an AuditScopingDisabled body).",
            "content": {
              "application/json": { "schema": { "oneOf": [{ "$ref": "#/components/schemas/Status" }, { "$ref": "#/components/schemas/AuditScopingDisabled" }] } }
            }
          }
        }
      }
    },
    "/notifications": {
      "get": @@NOTIFICATIONS@@
    },
    "/notifications/": {
      "get": @@NOTIFICATIONS_SUBTREE@@
    },
    "/health": {
      "get": {
        "operationId": "getHealth",
        "summary": "Liveness and readiness probe",
        "description": "Unauthenticated. Always answers 200 with the body ok.",
        "security": [],
        "responses": {
          "200": { "description": "The process is serving.", "content": { "text/plain": { "schema": { "type": "string", "const": "ok" } } } }
        }
      }
    },
    "/openapi.json": {
      "get": {
        "operationId": "getOpenAPI",
        "summary": "This OpenAPI 3.1 description",
        "description": "Authenticated like every route but /health: the document is served to a caller with a valid token only.",
        "responses": {
          "200": { "description": "The OpenAPI document.", "content": { "application/json": { "schema": { "type": "object" } } } },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "499": { "$ref": "#/components/responses/CallerClosed" },
          "503": { "$ref": "#/components/responses/KeyUnavailable" }
        }
      }
    }
  },
  "components": {
    "securitySchemes": {
      "bearerAuth": {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "JWT",
        "description": "A JWT signed RS256 by authn, verified against the key set at authn's /.well-known/jwks.json (URL_AUTHN, or JWT_JWKS_URL), selected by the token's kid. The signature is always checked. exp is required and enforced (5 s leeway): a correctly signed token without exp is refused with 401, as is an expired one. A token without aud, which every sign-in token is, is accepted; one with an aud is accepted only when it lists a name in TOKEN_AUDIENCE on the server, else 401 with the cause TokenAudienceMismatch. iss is not checked. Only RS256 is accepted, which is what authn signs; every other algorithm, including RS384, RS512, RSA-PSS, ECDSA, HMAC and none, is refused. A token that is expired or invalid answers 401; a key that cannot be fetched or is unknown answers 503. Checked first when both a header and a cookie are present."
      },
      "sessionCookie": {
        "type": "apiKey",
        "in": "cookie",
        "name": "krateo-session",
        "description": "The same JWT in a cookie, read only when no valid-looking Authorization: Bearer header is present. The cookie name is REFRESH_SESSION_COOKIE on the server, krateo-session by default."
      }
    },
    "headers": {
      "XKrateoEventScope": {
        "description": "The caller's resolved namespace scope: * for no restriction, none for no namespace, otherwise a comma-separated list of namespaces. Absent when the server does not scope.",
        "schema": { "type": "string" }
      }
    },
    "responses": {
      "BadRequest": { "description": "A malformed composition_id or window.", "content": { "text/plain": { "schema": { "type": "string" } } } },
      "Unauthorized": { "description": "No credentials, an expired or invalid token, a token issued for another recipient (details.causes[0].reason is TokenAudienceMismatch), with the optional sign-in check on a token issued before the person's sign-out (SessionEnded) or one of a person without a known sign-in (SessionCredentialMissing), or a token in the query string.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Status" } } } },
      "KeyUnavailable": { "description": "authn's signing key could not be fetched, or holds no key for the token's kid; or the optional sign-in check gave no clear answer or says that the person is blocked (details.causes[0].reason is SignInBlocked), both with Retry-After.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Status" } } } },
      "CallerClosed": { "description": "The caller went away before the answer. No body." },
      "InternalError": { "description": "ClickHouse or RBAC scope resolution failed. The server fails closed: it never widens access on an error.", "content": { "text/plain": { "schema": { "type": "string", "const": "internal error" } } } }
    },
    "schemas": {
      "Status": {
        "type": "object",
        "description": "The error body written by the authentication middleware, shaped like a Kubernetes metav1.Status.",
        "properties": {
          "kind": { "type": "string", "examples": ["Status"] },
          "apiVersion": { "type": "string", "examples": ["v1"] },
          "status": { "type": "string", "examples": ["Failure"] },
          "message": { "type": "string" },
          "reason": { "type": "string" },
          "details": {
            "type": "object",
            "description": "Present only when the refusal has a cause of its own.",
            "properties": {
              "causes": { "type": "array", "items": { "type": "object", "properties": { "reason": { "type": "string", "examples": ["TokenAudienceMismatch"] }, "message": { "type": "string" } } } }
            }
          },
          "code": { "type": "integer" }
        }
      },
      "AuditScopingDisabled": {
        "type": "object",
        "required": ["error", "reason", "detail"],
        "properties": {
          "error": { "type": "string" },
          "reason": { "type": "string", "const": "RBACScopingDisabled" },
          "detail": { "type": "string" }
        }
      },
      "EventComposition": {
        "type": "object",
        "required": ["id"],
        "properties": {
          "id": { "type": "string" },
          "namespace": { "type": "string", "description": "Omitted when empty." },
          "name": { "type": "string", "description": "Omitted when empty." }
        }
      },
      "SSEK8sEvent": {
        "type": "object",
        "description": "A Kubernetes event, rebuilt from a flattened ClickHouse row. The three timestamps all carry the resolved event time.",
        "required": ["metadata", "involvedObject", "reason", "message", "type", "firstTimestamp", "lastTimestamp", "eventTime", "source", "compositionId"],
        "properties": {
          "metadata": {
            "type": "object",
            "required": ["name", "namespace", "uid", "creationTimestamp"],
            "properties": {
              "name": { "type": "string" },
              "namespace": { "type": "string" },
              "uid": { "type": "string" },
              "creationTimestamp": { "type": "string" }
            }
          },
          "involvedObject": {
            "type": "object",
            "required": ["apiVersion", "kind", "name", "namespace", "uid"],
            "properties": {
              "apiVersion": { "type": "string" },
              "kind": { "type": "string" },
              "name": { "type": "string" },
              "namespace": { "type": "string" },
              "uid": { "type": "string" }
            }
          },
          "reason": { "type": "string" },
          "message": { "type": "string" },
          "type": { "type": "string", "description": "Normal or Warning." },
          "firstTimestamp": { "type": "string" },
          "lastTimestamp": { "type": "string" },
          "eventTime": { "type": "string" },
          "source": {
            "type": "object",
            "required": ["component"],
            "properties": { "component": { "type": "string" } }
          },
          "compositionId": { "type": "string", "description": "The krateo.io/composition-id, empty for an event with none." },
          "composition": { "$ref": "#/components/schemas/EventComposition", "description": "Present only when the event carries a composition id." }
        }
      },
      "AuditRecord": {
        "type": "object",
        "required": ["timestamp", "user", "action", "namespace", "outcome"],
        "properties": {
          "timestamp": { "type": "string", "description": "UTC, second precision (YYYY-MM-DDTHH:MM:SSZ)." },
          "user": { "type": "string" },
          "roles": { "type": "string" },
          "action": { "type": "string" },
          "verb": { "type": "string" },
          "resourceGroup": { "type": "string" },
          "resourceVersion": { "type": "string" },
          "resource": { "type": "string" },
          "resourceName": { "type": "string" },
          "namespace": { "type": "string", "description": "Empty for a cluster-scoped record." },
          "outcome": { "type": "string", "description": "success, failure, denied, or unknown (the result of the call is not known). Empty for a record written before a change was made: its result is a record of its own." },
          "statusCode": { "type": "string" },
          "message": { "type": "string" },
          "traceId": { "type": "string" },
          "sessionId": { "type": "string" }
        }
      }
    }
  }
}`

// notificationsOperation is the GET operation of the SSE route; the route is registered at
// /notifications and, as a subtree, at /notifications/ (any path below it reaches the same
// handler, and the topic comes from the query string alone).
const notificationsOperation = `{
        "operationId": "%s",
        "summary": "%s",
        "description": "Opens a text/event-stream. The stream carries live events only and has no resume: backfill a gap with GET /events?window=<gap> and de-duplicate by metadata.uid. The stream ends at the token's exp (final comment ': token expired'); with RBAC scoping on, the caller's scope is re-resolved every RBAC_SCOPING_CACHE_TTL and a scope that cannot be resolved ends the stream (final comment ': scope unavailable'). A slow consumer drops messages rather than stall the hub. Frames: a comment ': connected' on open; a comment ': keepalive' every 25 seconds; and event frames 'event: <topic>' then 'data: <SSEK8sEvent JSON>', where topic is 'krateo' for the global firehose or the composition id.",
        "parameters": [
          { "name": "composition_id", "in": "query", "required": false, "description": "Subscribe to this composition's topic only. Absent: the global firehose.", "schema": { "type": "string" } }
        ],
        "responses": {
          "200": {
            "description": "An open event stream.",
            "headers": { "X-Krateo-Event-Scope": { "$ref": "#/components/headers/XKrateoEventScope" } },
            "content": {
              "text/event-stream": {
                "schema": { "type": "string", "description": "Frames separated by a blank line. Each event frame is 'event: <topic>' and 'data: <JSON>'; the JSON is an SSEK8sEvent." }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "499": { "$ref": "#/components/responses/CallerClosed" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "503": { "$ref": "#/components/responses/KeyUnavailable" }
        }
      }`

// openAPIDocument is the template with both /notifications operations filled in.
var openAPIDocument = strings.NewReplacer(
	"@@NOTIFICATIONS@@", fmt.Sprintf(notificationsOperation, "streamNotifications", "Live Kubernetes events as a Server-Sent-Events stream"),
	"@@NOTIFICATIONS_SUBTREE@@", fmt.Sprintf(notificationsOperation, "streamNotificationsSubtree", "Same stream, at any path below /notifications/"),
).Replace(openAPIDocumentTemplate)

// handleOpenAPI serves the document. It sets no CORS headers of its own: withCORS does.
func handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(openAPIDocument))
}
