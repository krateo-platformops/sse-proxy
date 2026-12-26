package main

// GET /events with the filters reason and involved_object_uid.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	uidWanted  = "7d3f2c1a-0b5e-4c8d-9a6f-1e2d3c4b5a69"
	uidOther   = "0a1b2c3d-4e5f-4a7b-8c9d-0e1f2a3b4c5d"
	uidSameEnd = "5e6f7a8b-9c0d-4e1f-a2b3-1e2d3c4b5a69" // ends like uidWanted
	cidWanted  = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"
)

type filterRow struct {
	ts                      int64
	ns, reason, uid, cid, m string
}

// filterCH answers the /events query from its rows and applies a filter only when the query's text asks for it.
type filterCH struct {
	mu      sync.Mutex
	rows    []filterRow
	queries []string
}

func (f *filterCH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	sql, p := string(b), r.URL.Query()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, sql)
	asks := func(name string) bool { return strings.Contains(sql, "= {"+name+":String}") }
	since, _ := strconv.ParseInt(p.Get("param_since"), 10, 64)
	limit, _ := strconv.Atoi(p.Get("param_limit"))
	var hit []filterRow
	for _, row := range f.rows {
		switch {
		case row.ts < since,
			asks("reason") && row.reason != strings.ReplaceAll(p.Get("param_reason"), `\\`, `\`),
			asks("involved_object_uid") && row.uid != p.Get("param_involved_object_uid"),
			asks("composition_id") && row.cid != p.Get("param_composition_id"),
			strings.Contains(sql, "{namespaces:Array(String)}") && !strings.Contains(p.Get("param_namespaces"), "'"+row.ns+"'"):
			continue
		}
		hit = append(hit, row)
	}
	sort.SliceStable(hit, func(i, j int) bool { return hit[i].ts > hit[j].ts })
	if len(hit) > limit {
		hit = hit[:limit]
	}
	enc := json.NewEncoder(w)
	for _, row := range hit {
		_ = enc.Encode(map[string]any{"ts_unix": row.ts, "obj_namespace": row.ns, "obj_uid": row.uid, "reason": row.reason, "message": row.m, "composition_id": row.cid})
	}
}

// filterRows: 250 rows of the last minutes, and behind them the ones the filters look for.
func filterRows() []filterRow {
	now := time.Now().Unix()
	rows := []filterRow{
		{now - 3*86400, "team-b", "Ready", uidWanted, cidWanted, "wanted"},
		{now - 2*86400, "team-b", "Ready", uidOther, "", "same reason"},
		{now - 2*86400 - 60, "team-b", "Created", uidWanted, "", "same object"},
		{now - 5*86400, "team-b", "Ready", uidSameEnd, "", "same end, not " + uidWanted},
	}
	for i := 0; i < 250; i++ {
		rows = append(rows, filterRow{now - 10 - int64(i), "team-a", "Pulled", uidOther, "", fmt.Sprintf("newer %d", i)})
	}
	return rows
}

// getEvents asks the real router as user and returns the status and the messages of the events, in order.
func getEvents(t *testing.T, router http.Handler, user, query string) (int, []string) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/events?"+query, nil)
	r.Header.Set("Authorization", "Bearer "+mintFor(t, user, time.Hour))
	router.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		return w.Code, nil
	}
	if s := w.Header().Get(eventsStatusHeader); s != eventsStatusComplete {
		t.Fatalf("%s: %s = %s", query, eventsStatusHeader, s)
	}
	var evs []SSEK8sEvent
	if err := json.Unmarshal(w.Body.Bytes(), &evs); err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, e := range evs {
		out = append(out, e.Message)
	}
	return w.Code, out
}

// checkFilters asks what both the stand-in and a real ClickHouse must answer over filterRows. root sees every namespace, alice team-a, bob team-b.
func checkFilters(t *testing.T, router http.Handler) {
	t.Helper()
	// The reason for the filters: the newest 200 rows hide the wanted one.
	if _, got := getEvents(t, router, "root", ""); len(got) != 200 || strings.Contains(strings.Join(got, ","), "wanted") {
		t.Fatalf("without a filter: %d events, want the 200 newest and not the wanted one", len(got))
	}
	both := "reason=Ready&involved_object_uid=" + uidWanted
	for _, tc := range []struct {
		name, user, query string
		want              []string
	}{
		{"reason", "root", "reason=Ready", []string{"same reason", "wanted", "same end, not " + uidWanted}},
		{"object", "root", "involved_object_uid=" + uidWanted, []string{"same object", "wanted"}},
		{"both", "root", both, []string{"wanted"}},
		{"both and composition", "root", both + "&composition_id=" + cidWanted, []string{"wanted"}},
		{"both and another composition", "root", both + "&composition_id=" + uidOther, nil},
		{"both and a window that ends before", "root", both + "&window=24h", nil},
		{"both and a window that holds it", "root", both + "&window=96h", []string{"wanted"}},
		{"reason and limit", "root", "reason=Ready&limit=1", []string{"same reason"}},
		{"reason in other letters", "root", "reason=ready", nil},
		{"part of a reason", "root", "reason=Read", nil},
		{"object that is not there", "root", "involved_object_uid=" + cidWanted, nil},
		{"with rights to the namespace", "bob", both, []string{"wanted"}},
		{"without rights to the namespace", "alice", both, nil},
		{"without rights, the object only", "alice", "involved_object_uid=" + uidWanted, nil},
		{"without rights, the reason only", "alice", "reason=Ready", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, got := getEvents(t, router, tc.user, tc.query)
			if code != http.StatusOK || strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("HTTP %d, %d events %.200q, want %q", code, len(got), got, tc.want)
			}
		})
	}
}

func filterRouter(t *testing.T, cfg config, client *http.Client) http.Handler {
	t.Helper()
	return newRouter(cfg, testAuthConfig(), newHub(), client, newTestScoper(fakeKubeAPI(t, nil), time.Minute), nil)
}

func TestEventsFilters(t *testing.T) {
	f := &filterCH{rows: filterRows()}
	srv := httptest.NewServer(f)
	defer srv.Close()
	router := filterRouter(t, config{clickhouseURL: srv.URL}, srv.Client())
	checkFilters(t, router)

	// Every window of one request carries the filters: 1 h, 24 h, 168 h.
	f.queries = nil
	getEvents(t, router, "root", "reason=Ready&involved_object_uid="+uidWanted)
	if len(f.queries) != 3 {
		t.Fatalf("%d queries, want one per window", len(f.queries))
	}
	for _, q := range f.queries {
		if !strings.Contains(q, "{reason:String}") || !strings.Contains(q, "{involved_object_uid:String}") {
			t.Fatalf("a window without the filters:\n%s", q)
		}
	}
}

func TestEventsFilters_Refused(t *testing.T) {
	f := &filterCH{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	router := filterRouter(t, config{clickhouseURL: srv.URL}, srv.Client())
	for name, q := range map[string]url.Values{
		"object: not a UUID":         {"involved_object_uid": {"node-1"}},
		"object: no dashes":          {"involved_object_uid": {strings.ReplaceAll(uidWanted, "-", "")}},
		"object: more after it":      {"involved_object_uid": {uidWanted + "' OR '1'='1"}},
		"object: line end after it":  {"involved_object_uid": {uidWanted + "\n"}},
		"reason: 129 characters":     {"reason": {strings.Repeat("a", 129)}},
		"reason: a tab":              {"reason": {"a\tb"}},
		"reason: a line end":         {"reason": {"Ready\n"}},
		"reason: a zero byte":        {"reason": {"a\x00"}},
		"reason: not UTF-8":          {"reason": {"a\xff"}},
		"reason good, object not":    {"reason": {"Ready"}, "involved_object_uid": {"x"}},
		"object good, reason is not": {"reason": {"a\x7f"}, "involved_object_uid": {uidWanted}},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _ := getEvents(t, router, "root", q.Encode()); code != http.StatusBadRequest {
				t.Fatalf("HTTP %d, want 400", code)
			}
		})
	}
	if len(f.queries) != 0 {
		t.Fatalf("%d queries were sent for refused requests", len(f.queries))
	}
	for name, q := range map[string]string{"128 characters": "reason=" + strings.Repeat("a", 128), "empty values are no filter": "reason=&involved_object_uid="} {
		if code, _ := getEvents(t, router, "root", q); code != http.StatusOK {
			t.Fatalf("%s: HTTP %d, want 200", name, code)
		}
	}
}

// The values travel as parameters, never in the query's text.
func TestEventsFilters_AreBound(t *testing.T) {
	for _, reason := range []string{"FailedMount", "x' OR 1=1 --", "{since:Int64}", "/*NAMESPACE_PREDICATE*/", `a\tb`} {
		q, p, err := buildEventsQuery(url.Values{"reason": {reason}, "involved_object_uid": {strings.ToUpper(uidWanted)}}, testScope("team-a"), testSince)
		if err != nil {
			t.Fatal(err)
		}
		plain, _, _ := buildEventsQuery(url.Values{"reason": {"Other"}, "involved_object_uid": {uidOther}}, testScope("team-a"), testSince)
		if q != plain {
			t.Fatalf("the text of the query depends on the value %q:\n%s", reason, q)
		}
		// ClickHouse reads a parameter with backslash escapes.
		if want := strings.ReplaceAll(reason, `\`, `\\`); p["reason"] != want {
			t.Fatalf("reason is bound as %q, want %q", p["reason"], want)
		}
		if p["involved_object_uid"] != strings.ToUpper(uidWanted) || p["namespaces"] != "['team-a']" {
			t.Fatalf("parameters: %v", p)
		}
	}
}

// Without the two filters the query is what it was, letter by letter (testdata/events_queries.sql).
func TestEventsFilters_AbsentChangeNothing(t *testing.T) {
	golden, err := os.ReadFile("testdata/events_queries.sql")
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for _, c := range []struct {
		name, query string
		scope       *nsScope
	}{
		{"plain", "limit=5", nil},
		{"composition", "composition_id=" + cidWanted, nil},
		{"scoped", "reason=&involved_object_uid=", testScope("team-a")},
		{"composition, scoped", "composition_id=" + cidWanted, testScope("team-a")},
	} {
		q, p, err := buildEventsQuery(mustValues(t, c.query), c.scope, testSince)
		if err != nil {
			t.Fatal(err)
		}
		for name := range p {
			if strings.HasPrefix(name, "reason") || strings.HasPrefix(name, "involved") {
				t.Errorf("%s: a parameter %s nobody asked for", c.name, name)
			}
		}
		fmt.Fprintf(&got, "-- %s\n%s\n", c.name, q)
	}
	if got.String() != string(golden) {
		t.Fatalf("the query changed:\n%s", got.String())
	}
}

func TestEventsFilters_AreDescribed(t *testing.T) {
	get := openAPISpec(t)["paths"].(map[string]any)["/events"].(map[string]any)["get"].(map[string]any)
	names := map[string]bool{}
	for _, p := range get["parameters"].([]any) {
		names[p.(map[string]any)["name"].(string)] = true
	}
	if !names["reason"] || !names["involved_object_uid"] {
		t.Fatalf("the OpenAPI document describes %v", names)
	}
}

// The same answers from a real ClickHouse. Skipped unless CH_TEST_URL is set (see namespace_since_clickhouse_test.go).
func TestEventsFiltersClickHouse(t *testing.T) {
	base := os.Getenv("CH_TEST_URL")
	if base == "" {
		t.Skip("CH_TEST_URL not set")
	}
	chReset(t, base)
	insert := func(rows []filterRow) {
		var b strings.Builder
		b.WriteString("INSERT INTO otel_logs (Timestamp, ServiceName, Body, ResourceAttributes, LogAttributes) VALUES ")
		for i, r := range rows {
			if i > 0 {
				b.WriteString(",")
			}
			body, _ := json.Marshal(map[string]any{"object": map[string]any{"reason": r.reason, "message": r.m, "type": "Normal",
				"involvedObject": map[string]any{"kind": "Pod", "name": "x", "namespace": r.ns, "uid": r.uid}}})
			fmt.Fprintf(&b, "(toDateTime64(%d, 9), 'k8s', '%s', map('telemetry.source','k8s-events','k8s.namespace.name','%s'), map('krateo.io/composition-id','%s'))",
				r.ts, strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(string(body)), r.ns, r.cid)
		}
		chExec(t, base, b.String())
	}
	insert(filterRows())
	router := filterRouter(t, config{clickhouseURL: base, clickhouseUser: "default"}, http.DefaultClient)
	checkFilters(t, router)

	// Values that mean something to ClickHouse's parameter syntax or to SQL are compared as they are.
	odd := []string{`a\tb`, `\N`, `it's 100%`, `Größe`, `x' OR 1=1 --`}
	for i, reason := range odd {
		insert([]filterRow{{time.Now().Unix() - 60, "team-b", reason, uidOther, "", fmt.Sprintf("odd %d", i)}})
	}
	for i, reason := range odd {
		if code, got := getEvents(t, router, "root", url.Values{"reason": {reason}}.Encode()); code != http.StatusOK || strings.Join(got, ",") != fmt.Sprintf("odd %d", i) {
			t.Errorf("reason %q: HTTP %d, %q", reason, code, got)
		}
	}
}
