package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

// openAPISpec fetches the document through the real router, as a client would.
func openAPISpec(t *testing.T) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	req.Header.Set("Authorization", "Bearer "+mint(t, time.Hour))
	testRouter().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /openapi.json with a valid token = %d, want 200: %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("/openapi.json is not JSON: %v", err)
	}
	return doc
}

// TestOpenAPI_PathsMatchRegisteredRoutes fails when a route is registered and not
// described, or described and not registered, and when a route's declared security
// differs from whether it sits behind requireBearer.
func TestOpenAPI_PathsMatchRegisteredRoutes(t *testing.T) {
	doc := openAPISpec(t)
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.1.") {
		t.Fatalf("openapi = %q, want 3.1.x", v)
	}
	paths, _ := doc["paths"].(map[string]any)

	_, routes := buildMux(config{}, testAuthConfig(), nil, http.DefaultClient, nil, nil)
	registered := map[string]bool{}
	for _, r := range routes {
		registered[r.pattern] = r.authenticated
	}

	var problems []string
	for p, authenticated := range registered {
		item, ok := paths[p].(map[string]any)
		if !ok {
			problems = append(problems, "registered but not in the spec: "+p)
			continue
		}
		for method, raw := range item {
			op, _ := raw.(map[string]any)
			if !declaresSecurity(doc, op, authenticated) {
				problems = append(problems, method+" "+p+": spec security disagrees with the router (authenticated="+map[bool]string{true: "true", false: "false"}[authenticated]+")")
			}
		}
	}
	for p := range paths {
		if _, ok := registered[p]; !ok {
			problems = append(problems, "in the spec but not registered: "+p)
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("route table and OpenAPI document differ:\n  %s", strings.Join(problems, "\n  "))
	}
}

// declaresSecurity reports whether an operation's effective security (its own, else the
// document's) requires credentials exactly when the router does.
func declaresSecurity(doc, op map[string]any, authenticated bool) bool {
	sec, ok := op["security"]
	if !ok {
		sec = doc["security"]
	}
	list, _ := sec.([]any)
	return (len(list) > 0) == authenticated
}

// TestOpenAPI_ProtectedRoutesAreRefusedWithoutCredentials ties the spec's "requires
// credentials" to behaviour: every route the spec says is secured answers 401 to an
// anonymous caller, and every one it says is open does not.
func TestOpenAPI_ProtectedRoutesAreRefusedWithoutCredentials(t *testing.T) {
	doc := openAPISpec(t)
	paths, _ := doc["paths"].(map[string]any)
	router := testRouter()
	for p, rawItem := range paths {
		item, _ := rawItem.(map[string]any)
		op, _ := item["get"].(map[string]any)
		secured := declaresSecurity(doc, op, true)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if got := w.Code == http.StatusUnauthorized; got != secured {
			t.Errorf("%s: spec says secured=%v, anonymous GET answered %d", p, secured, w.Code)
		}
	}
}

// TestOpenAPI_RefsResolve keeps every $ref pointing at a component that exists.
func TestOpenAPI_RefsResolve(t *testing.T) {
	doc := openAPISpec(t)
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok {
				var cur any = doc
				for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
					m, _ := cur.(map[string]any)
					if cur = m[part]; cur == nil {
						t.Errorf("unresolved $ref %s", ref)
						return
					}
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(doc)
}

// TestOpenAPI_DocumentNeedsAToken: the document is served to an authenticated caller only.
// The control is the same request with a valid token, which openAPISpec makes and requires
// to answer 200.
func TestOpenAPI_DocumentNeedsAToken(t *testing.T) {
	_ = openAPISpec(t) // control: 200 with a token
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := httptest.NewRecorder()
		testRouter().ServeHTTP(w, httptest.NewRequest(method, "/openapi.json", nil))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("anonymous %s /openapi.json = %d, want 401", method, w.Code)
		}
	}
}
