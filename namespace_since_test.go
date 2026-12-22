package main

// A tenant sees audit records and events from the creation of its namespace onwards.
//
// The ten cases of the rule, under exactly these names, here at the level of the scope (what resolve builds from
// the namespace objects, and what allows and the query parameters say about a record). The same ten run against
// a real ClickHouse in namespace_since_clickhouse_test.go when CH_TEST_URL is set.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/plumbing/jwtutil"
)

// The fakes of the other tests create their namespaces at the fifth second of the epoch, so the start they
// resolve to (creation minus creationSlack) is 0 and a message with no time (0) stays visible.
const testCreated = "1970-01-01T00:00:05Z"

const testCreatedUnix int64 = 5

// testScope is a scope that lets the named namespaces through from the beginning of time.
func testScope(names ...string) *nsScope {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	since := make(map[string]int64, len(sorted))
	for _, n := range sorted {
		since[n] = 0
	}
	return &nsScope{namespaces: sorted, since: since}
}

func resolveFor(t *testing.T, srv *httptest.Server, user string, configured map[string]int64) *nsScope {
	t.Helper()
	s := newTestScoper(srv, time.Minute)
	s.since = configured
	scope, err := s.scopeFor(context.Background(), jwtutil.UserInfo{Username: user})
	if err != nil {
		t.Fatalf("scopeFor: %v", err)
	}
	return scope
}

// The creation time every case measures from.
var sinceT = time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

func ts(t time.Time) int64 { return t.Unix() }

func TestNamespaceSinceRule(t *testing.T) {
	created := map[string]string{"tenant-a": sinceT.Format(time.RFC3339)}

	t.Run("1 record one day before the creation", func(t *testing.T) {
		scope := scopedFor(t, created, nil)
		if scope.allows("tenant-a", ts(sinceT.Add(-24*time.Hour))) {
			t.Error("a record a day before the creation must be hidden")
		}
	})
	t.Run("2 record in the same second as the creation", func(t *testing.T) {
		scope := scopedFor(t, created, nil)
		if !scope.allows("tenant-a", ts(sinceT)) {
			t.Error("a record in the second of the creation must be visible")
		}
	})
	t.Run("3 record 4 s before", func(t *testing.T) {
		scope := scopedFor(t, created, nil)
		if !scope.allows("tenant-a", ts(sinceT.Add(-4*time.Second))) {
			t.Error("a record 4 s before the creation must be visible")
		}
	})
	t.Run("4 record 6 s before", func(t *testing.T) {
		scope := scopedFor(t, created, nil)
		if scope.allows("tenant-a", ts(sinceT.Add(-6*time.Second))) {
			t.Error("a record 6 s before the creation must be hidden")
		}
		// the boundary itself: exactly 5 s before is the first visible second
		if !scope.allows("tenant-a", ts(sinceT.Add(-5*time.Second))) {
			t.Error("a record 5 s before is the first visible second")
		}
	})
	t.Run("5 caller with `all`", func(t *testing.T) {
		scope := &nsScope{allowAll: true}
		for _, d := range []time.Duration{-24 * time.Hour, 0, -4 * time.Second, -6 * time.Second} {
			if !scope.allows("tenant-a", ts(sinceT.Add(d))) {
				t.Errorf("an unrestricted caller must see the record at %v", d)
			}
		}
		q, params, err := buildAuditQuery(url.Values{}, scope, 0)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(q, "arrayExists") || params["sinces"] != "" || params["namespaces"] != "" {
			t.Errorf("an unrestricted caller gets no namespace or time condition: %q %v", q, params)
		}
	})
	t.Run("6 two namespaces with different creation times", func(t *testing.T) {
		scope := scopedFor(t, map[string]string{
			"tenant-a": sinceT.Format(time.RFC3339),
			"tenant-b": sinceT.Add(time.Hour).Format(time.RFC3339),
		}, nil)
		mid := ts(sinceT.Add(30 * time.Minute))
		if !scope.allows("tenant-a", mid) || scope.allows("tenant-b", mid) {
			t.Error("at +30 min tenant-a is visible and tenant-b (created at +60 min) is not")
		}
		late := ts(sinceT.Add(90 * time.Minute))
		if !scope.allows("tenant-a", late) || !scope.allows("tenant-b", late) {
			t.Error("at +90 min both are visible")
		}
		names, froms := scope.windows()
		if strings.Join(names, ",") != "tenant-a,tenant-b" || froms[1]-froms[0] != 3600 {
			t.Errorf("the query parameters carry each namespace's own start: %v %v", names, froms)
		}
	})
	t.Run("7 permitted namespace without a readable time", func(t *testing.T) {
		scope := scopedFor(t, map[string]string{"tenant-a": "", "tenant-b": sinceT.Format(time.RFC3339)}, nil)
		if scope.allows("tenant-a", ts(sinceT.Add(24*time.Hour))) {
			t.Error("a namespace with no readable creation time must show nothing")
		}
		if !scope.allows("tenant-b", ts(sinceT)) {
			t.Error("the other namespace is not affected")
		}
		names, _ := scope.windows()
		if len(names) != 1 || names[0] != "tenant-b" {
			t.Errorf("the query may name only the namespace with a start: %v", names)
		}
		// X-Krateo-Event-Scope stays as it is: it lists the permitted namespaces.
		if v, _ := scope.scopeHeaderValue(); v != "tenant-a,tenant-b" {
			t.Errorf("the scope header must not change: %q", v)
		}
		only := scopedFor(t, map[string]string{"tenant-a": ""}, nil)
		if !only.nothingVisible() {
			t.Error("with no namespace left no query is made")
		}
	})
	t.Run("8 configured date earlier than the creation", func(t *testing.T) {
		conf := map[string]int64{"tenant-a": ts(sinceT.Add(-48 * time.Hour))}
		scope := scopedFor(t, created, conf)
		if !scope.allows("tenant-a", ts(sinceT.Add(-24*time.Hour))) {
			t.Error("with a configured date 48 h earlier, a record 24 h before the creation is visible")
		}
		if scope.allows("tenant-a", ts(sinceT.Add(-49*time.Hour))) {
			t.Error("a record before the configured date is hidden")
		}
		// a configured date also stands for a namespace whose object carries no time
		scope = scopedFor(t, map[string]string{"tenant-a": ""}, conf)
		if !scope.allows("tenant-a", ts(sinceT)) {
			t.Error("a configured date is a start even when the object has no readable time")
		}
	})
	t.Run("9 configured date malformed", func(t *testing.T) {
		for _, bad := range []string{
			`{"tenant-a":"yesterday"}`,
			`{"tenant-a":"2026-12-01"}`,
			`{"tenant-a":"2026-12-01T00:00:00+01:00"}`,
			`{"tenant-a":"2026-12-01T00:00:00.5Z"}`,
			`{"tenant-a":"2026-13-01T00:00:00Z"}`,
			`{"tenant-a":"` + time.Now().Add(48*time.Hour).UTC().Format("2006-01-02T15:04:05Z") + `"}`, // in the future: it would hide everything
			`{"tenant-a":1}`,
			`{"Tenant A":"2026-12-01T00:00:00Z"}`,
			`{"":"2026-12-01T00:00:00Z"}`,
			`["tenant-a"]`,
			`not json`,
		} {
			if m, err := parseNamespaceSince(bad); err == nil {
				t.Errorf("%s must be refused, got %v", bad, m)
			}
		}
		good, err := parseNamespaceSince(`{"tenant-a":"2026-12-01T00:00:00Z"}`)
		if err != nil || good["tenant-a"] != time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Unix() {
			t.Errorf("a good map must parse: %v %v", good, err)
		}
		if m, err := parseNamespaceSince(""); err != nil || m != nil {
			t.Errorf("empty means none: %v %v", m, err)
		}
		// at start: the proxy refuses to come up
		srv := scopedKube(t, created)
		t.Setenv(envRBACScopingEnabled, "true")
		t.Setenv(envKubeAPIURL, srv.URL)
		t.Setenv(envNamespaceSince, `{"tenant-a":"yesterday"}`)
		if s, err := loadRBACScoper(); err == nil || s != nil {
			t.Error("a malformed NAMESPACE_SINCE must stop the proxy at start")
		}
		t.Setenv(envNamespaceSince, `{"tenant-a":"2026-12-01T00:00:00Z"}`)
		if s, err := loadRBACScoper(); err != nil || s == nil || len(s.since) != 1 {
			t.Errorf("a good NAMESPACE_SINCE loads: %v %v", s, err)
		}
	})
	t.Run("10 a namespace filter chosen by the caller (auditNamespace)", func(t *testing.T) {
		scope := scopedFor(t, created, nil)
		// The caller names another namespace, and its own, in every parameter a client might try.
		q := url.Values{"namespace": {"tenant-z"}, "auditNamespace": {"tenant-z"}, "namespaces": {"tenant-z"}, "k8s.namespace.name": {"tenant-z"}}
		for name, build := range map[string]func() (string, map[string]string, error){
			"audit":  func() (string, map[string]string, error) { return buildAuditQuery(q, scope, 0) },
			"events": func() (string, map[string]string, error) { return buildEventsQuery(q, scope, 1) },
		} {
			query, params, err := build()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if params["namespaces"] != "['tenant-a']" || params["sinces"] != "["+strconv.FormatInt(ts(sinceT.Add(-5*time.Second)), 10)+"]" {
				t.Errorf("%s: the scope's own namespace and start are the only ones bound: %v", name, params)
			}
			if strings.Contains(query, "tenant-z") || strings.Contains(strings.Join(mapValues(params), " "), "tenant-z") {
				t.Errorf("%s: a namespace chosen by the caller reaches the query", name)
			}
			if !strings.Contains(query, "arrayExists") {
				t.Errorf("%s: the same limit applies: no arrayExists in %q", name, query)
			}
			// nothing is concatenated: the start's digits are not in the SQL text
			if strings.Contains(query, strconv.FormatInt(ts(sinceT), 10)[:8]) {
				t.Errorf("%s: a time is written into the SQL text", name)
			}
		}
	})
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// scopedFor resolves the scope of a caller who is not allowed everywhere: the fake kube lets every review pass
// per namespace and fails the cluster-wide one, via the user name.
func scopedFor(t *testing.T, created map[string]string, configured map[string]int64) *nsScope {
	t.Helper()
	srv := scopedKube(t, created)
	return resolveFor(t, srv, "tenant", configured)
}

// scopedKube is a Kubernetes API with these namespaces (name -> creationTimestamp, "" for none), where the
// cluster-wide review (no namespace) is refused and a review in a namespace is allowed: a scoped caller.
func scopedKube(t *testing.T, created map[string]string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, _ *http.Request) {
		names := make([]string, 0, len(created))
		for n := range created {
			names = append(names, n)
		}
		sort.Strings(names)
		items := make([]map[string]any, 0, len(names))
		for _, n := range names {
			md := map[string]any{"name": n}
			if created[n] != "" {
				md["creationTimestamp"] = created[n]
			}
			items = append(items, map[string]any{"metadata": md})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
	})
	mux.HandleFunc("/apis/authorization.k8s.io/v1/subjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
		var sar struct {
			Spec struct {
				ResourceAttributes struct {
					Namespace string `json:"namespace"`
				} `json:"resourceAttributes"`
			} `json:"spec"`
		}
		_ = json.NewDecoder(r.Body).Decode(&sar)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"allowed": sar.Spec.ResourceAttributes.Namespace != ""}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// The live stream applies the same start, event by event, with the event's own time.
func TestNamespaceSinceLiveStream(t *testing.T) {
	scope := scopedFor(t, map[string]string{"tenant-a": sinceT.Format(time.RFC3339)}, nil)
	c := scopedClient("", 4, scope)
	at := func(d time.Duration) sseMessage {
		return sseMessage{topic: globalTopic, namespace: "tenant-a", ts: ts(sinceT.Add(d))}
	}
	if c.wants(at(-time.Hour)) {
		t.Error("a live event from before the creation must not be delivered")
	}
	if !c.wants(at(0)) || !c.wants(at(-4*time.Second)) {
		t.Error("a live event from the creation onwards must be delivered")
	}
	if c.wants(sseMessage{topic: globalTopic, namespace: "tenant-b", ts: ts(sinceT.Add(time.Hour))}) {
		t.Error("another namespace is never delivered")
	}
	if c.wants(sseMessage{topic: globalTopic, namespace: "", ts: ts(sinceT.Add(time.Hour))}) {
		t.Error("a cluster-scoped event is never delivered to a scoped caller")
	}
}

// Each resolution reads the namespaces as they are listed then: a start is never carried over from an earlier one.
func TestNamespaceSinceEachResolutionReadsTheStartsAsListedThen(t *testing.T) {
	var table atomicMap
	table.set(map[string]string{"tenant-a": sinceT.Format(time.RFC3339)})
	srv := scopedKubeFunc(t, table.get)
	s := newTestScoper(srv, time.Nanosecond) // every call resolves
	first, err := s.scopeFor(context.Background(), jwtutil.UserInfo{Username: "tenant"})
	if err != nil {
		t.Fatal(err)
	}
	table.set(map[string]string{"tenant-a": sinceT.Add(48 * time.Hour).Format(time.RFC3339)})
	time.Sleep(5 * time.Millisecond)
	second, err := s.scopeFor(context.Background(), jwtutil.UserInfo{Username: "tenant"})
	if err != nil {
		t.Fatal(err)
	}
	at := ts(sinceT.Add(time.Hour))
	if !first.allows("tenant-a", at) {
		t.Fatal("setup: the first scope shows a record an hour after the listed time")
	}
	if second.allows("tenant-a", at) {
		t.Error("the second scope must start from the time listed then")
	}
}

// atomicMap is a namespace table the fake API reads while the test changes it.
type atomicMap struct {
	mu sync.Mutex
	m  map[string]string
}

func (a *atomicMap) set(m map[string]string) { a.mu.Lock(); a.m = m; a.mu.Unlock() }
func (a *atomicMap) get() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.m
}

// scopedKubeFunc is scopedKube reading the namespaces from a function at each call.
func scopedKubeFunc(t *testing.T, created func() map[string]string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, _ *http.Request) {
		cur := created()
		items := make([]map[string]any, 0, len(cur))
		for n, c := range cur {
			md := map[string]any{"name": n}
			if c != "" {
				md["creationTimestamp"] = c
			}
			items = append(items, map[string]any{"metadata": md})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
	})
	mux.HandleFunc("/apis/authorization.k8s.io/v1/subjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
		var sar struct {
			Spec struct {
				ResourceAttributes struct {
					Namespace string `json:"namespace"`
				} `json:"resourceAttributes"`
			} `json:"spec"`
		}
		_ = json.NewDecoder(r.Body).Decode(&sar)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"allowed": sar.Spec.ResourceAttributes.Namespace != ""}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// A scope keeps the starts it was resolved with until it expires; a scope resolved later reads the listing as it is then.
func TestNamespaceSinceAScopeKeepsItsStartsUntilItExpires(t *testing.T) {
	var table atomicMap
	table.set(map[string]string{"tenant-a": sinceT.Format(time.RFC3339)})
	srv := scopedKubeFunc(t, table.get)
	s := newTestScoper(srv, time.Hour) // nothing lapses during the test
	ctx := context.Background()
	callerA, err := s.scopeFor(ctx, jwtutil.UserInfo{Username: "caller-a"})
	if err != nil {
		t.Fatal(err)
	}
	listed := sinceT.Add(48 * time.Hour)
	table.set(map[string]string{"tenant-a": listed.Format(time.RFC3339)}) // listed with a later creation time
	callerB, err := s.scopeFor(ctx, jwtutil.UserInfo{Username: "caller-b"})
	if err != nil {
		t.Fatal(err)
	}
	stillCached, err := s.scopeFor(ctx, jwtutil.UserInfo{Username: "caller-a"})
	if err != nil {
		t.Fatal(err)
	}
	if stillCached != callerA {
		t.Fatal("setup: the entry of caller A must still be the cached one")
	}
	record := ts(sinceT.Add(time.Hour))
	if !stillCached.allows("tenant-a", record) {
		t.Error("a cached scope keeps the starts it was resolved with until it expires")
	}
	if callerB.allows("tenant-a", record) {
		t.Error("a scope resolved later must carry the start listed then")
	}
	if !callerB.allows("tenant-a", ts(listed)) {
		t.Error("and show a record from that start")
	}
}

// A name listed twice never has the earlier time win silently.
func TestNamespaceSinceNameListedTwice(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]any{"name": "tenant-a", "creationTimestamp": sinceT.Format(time.RFC3339)}},
			{"metadata": map[string]any{"name": "tenant-a", "creationTimestamp": sinceT.Add(time.Hour).Format(time.RFC3339)}},
			{"metadata": map[string]any{"name": "tenant-b", "creationTimestamp": sinceT.Format(time.RFC3339)}},
			{"metadata": map[string]any{"name": "tenant-b"}},
		}})
	})
	mux.HandleFunc("/apis/authorization.k8s.io/v1/subjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
		var sar struct {
			Spec struct {
				ResourceAttributes struct {
					Namespace string `json:"namespace"`
				} `json:"resourceAttributes"`
			} `json:"spec"`
		}
		_ = json.NewDecoder(r.Body).Decode(&sar)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"allowed": sar.Spec.ResourceAttributes.Namespace != ""}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	scope := resolveFor(t, srv, "tenant", nil)
	if len(scope.namespaces) != 2 {
		t.Errorf("each name once: %v", scope.namespaces)
	}
	if scope.allows("tenant-a", ts(sinceT.Add(30*time.Minute))) || !scope.allows("tenant-a", ts(sinceT.Add(time.Hour))) {
		t.Error("the later of two times stands for tenant-a")
	}
	if scope.allows("tenant-b", ts(sinceT.Add(24*time.Hour))) {
		t.Error("a name with an unreadable time on one entry is left out")
	}
}
