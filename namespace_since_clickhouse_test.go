package main

// The rule "a tenant sees audit records and events from the creation of its namespace onwards", against a real
// ClickHouse, with the real query builders. Skipped unless CH_TEST_URL is set (http://host:8123, a throwaway
// server: the test drops and creates krateo_audit and otel_logs). CH_BENCH_ROWS=3000000 adds the measurement.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// chURL is the address of the throwaway ClickHouse. Without one the test is skipped, but not in this repository's workflow: there it fails, so a run
// without ClickHouse is never green.
func chURL(t *testing.T) string {
	t.Helper()
	base := os.Getenv("CH_TEST_URL")
	if base == "" {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal("CH_TEST_URL is not set: the workflow runs these tests against a real ClickHouse")
		}
		t.Skip("CH_TEST_URL not set")
	}
	return base
}

func chExec(t *testing.T, base, sql string) string {
	t.Helper()
	resp, err := http.Post(base, "text/plain", strings.NewReader(sql))
	if err != nil {
		t.Fatalf("clickhouse: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clickhouse %d: %s\n%s", resp.StatusCode, b, sql)
	}
	return string(b)
}

const chTables = `
CREATE TABLE krateo_audit (
  Timestamp DateTime64(9) CODEC(Delta, ZSTD(1)),
  TimestampTime DateTime DEFAULT toDateTime(Timestamp),
  TraceId String, ServiceName LowCardinality(String), Body String,
  ResourceAttributes Map(LowCardinality(String), String),
  LogAttributes Map(LowCardinality(String), String)
) ENGINE = MergeTree PARTITION BY toDate(TimestampTime) ORDER BY (toStartOfHour(Timestamp), Timestamp);
CREATE TABLE otel_logs (
  Timestamp DateTime64(9) CODEC(Delta, ZSTD(1)),
  TimestampTime DateTime DEFAULT toDateTime(Timestamp),
  TraceId String, ServiceName LowCardinality(String), Body String,
  ResourceAttributes Map(LowCardinality(String), String),
  LogAttributes Map(LowCardinality(String), String)
) ENGINE = MergeTree PARTITION BY toDate(TimestampTime) ORDER BY (ServiceName, TimestampTime, Timestamp)`

func chReset(t *testing.T, base string) {
	chExec(t, base, "DROP TABLE IF EXISTS krateo_audit")
	chExec(t, base, "DROP TABLE IF EXISTS otel_logs")
	for _, stmt := range strings.Split(chTables, ";") {
		chExec(t, base, stmt)
	}
}

// chRecord inserts one audit row and one k8s event row for the namespace at the time, tagged with label.
func chRecord(t *testing.T, base, ns string, at time.Time, label string) {
	t.Helper()
	stamp := at.UTC().Format("2006-01-02 15:04:05")
	chExec(t, base, fmt.Sprintf(`INSERT INTO krateo_audit (Timestamp, ServiceName, Body, LogAttributes) VALUES (toDateTime64('%s', 9, 'UTC'), 'a', '', map('event.name','audit','k8s.namespace.name','%s','user.name','%s'))`, stamp, ns, label))
	body := fmt.Sprintf(`{"object":{"reason":"R","message":"%s","type":"Normal","involvedObject":{"namespace":"%s","name":"x","kind":"Pod"}}}`, label, ns)
	chExec(t, base, fmt.Sprintf(`INSERT INTO otel_logs (Timestamp, ServiceName, Body, ResourceAttributes) VALUES (toDateTime64('%s', 9, 'UTC'), 'k8s', '%s', map('telemetry.source','k8s-events','k8s.namespace.name','%s'))`, stamp, strings.ReplaceAll(body, "'", "\\'"), ns))
}

// chVisible runs both reads for the scope and returns the labels each shows, sorted.
func chVisible(t *testing.T, cfg config, scope *nsScope) (audit, events []string) {
	t.Helper()
	ctx := context.Background()
	q, params, err := buildAuditQuery(url.Values{}, scope, 0)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := queryAuditRecords(ctx, http.DefaultClient, cfg, q, params)
	if err != nil {
		t.Fatalf("audit query: %v", err)
	}
	for _, r := range rows {
		audit = append(audit, r.User)
	}
	eq, ep, err := buildEventsQuery(url.Values{}, scope, 1)
	if err != nil {
		t.Fatal(err)
	}
	er, err := queryClickHouse(ctx, http.DefaultClient, cfg, eq, ep)
	if err != nil {
		t.Fatalf("events query: %v", err)
	}
	for _, r := range er {
		events = append(events, r.Message)
	}
	sort.Strings(audit)
	sort.Strings(events)
	return audit, events
}

func TestNamespaceSinceClickHouse(t *testing.T) {
	base := chURL(t)
	cfg := config{clickhouseURL: base, clickhouseUser: "default"}
	chReset(t, base)
	T := sinceT
	chRecord(t, base, "tenant-a", T.Add(-24*time.Hour), "a-day-before")
	chRecord(t, base, "tenant-a", T, "same-second")
	chRecord(t, base, "tenant-a", T.Add(-4*time.Second), "four-before")
	chRecord(t, base, "tenant-a", T.Add(-6*time.Second), "six-before")
	chRecord(t, base, "tenant-a", T.Add(-49*time.Hour), "far-before")
	chRecord(t, base, "tenant-b", T.Add(30*time.Minute), "b-plus-30")
	chRecord(t, base, "tenant-b", T.Add(90*time.Minute), "b-plus-90")
	chRecord(t, base, "tenant-c", T.Add(time.Hour), "c-no-start")
	chRecord(t, base, "tenant-z", T.Add(time.Hour), "other-tenant")

	check := func(name string, scope *nsScope, want ...string) {
		t.Helper()
		sort.Strings(want)
		a, e := chVisible(t, cfg, scope)
		if strings.Join(a, ",") != strings.Join(want, ",") {
			t.Errorf("%s: audit shows %v, want %v", name, a, want)
		}
		if strings.Join(e, ",") != strings.Join(want, ",") {
			t.Errorf("%s: events show %v, want %v", name, e, want)
		}
	}
	a := map[string]string{"tenant-a": T.Format(time.RFC3339)}
	t.Run("1 record one day before the creation", func(t *testing.T) {
		scope := scopedFor(t, a, nil)
		check("tenant-a", scope, "same-second", "four-before")
	})
	t.Run("2 record in the same second as the creation", func(t *testing.T) {
		check("tenant-a", scopedFor(t, a, nil), "same-second", "four-before")
	})
	t.Run("3 record 4 s before", func(t *testing.T) {
		check("tenant-a", scopedFor(t, a, nil), "same-second", "four-before")
	})
	t.Run("4 record 6 s before", func(t *testing.T) {
		check("tenant-a", scopedFor(t, a, nil), "same-second", "four-before")
	})
	t.Run("5 caller with `all`", func(t *testing.T) {
		q, params, err := buildAuditQuery(url.Values{}, &nsScope{allowAll: true}, 0)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := queryAuditRecords(context.Background(), http.DefaultClient, cfg, q, params)
		if err != nil || len(rows) != 9 {
			t.Errorf("an unrestricted caller sees all 9 audit rows incl. the first four: %d %v", len(rows), err)
		}
	})
	t.Run("6 two namespaces with different creation times", func(t *testing.T) {
		scope := scopedFor(t, map[string]string{"tenant-a": T.Format(time.RFC3339), "tenant-b": T.Add(time.Hour).Format(time.RFC3339)}, nil)
		check("a+b", scope, "same-second", "four-before", "b-plus-90")
	})
	t.Run("7 permitted namespace without a readable time", func(t *testing.T) {
		scope := scopedFor(t, map[string]string{"tenant-a": T.Format(time.RFC3339), "tenant-c": ""}, nil)
		check("a+c", scope, "same-second", "four-before")
	})
	t.Run("8 configured date earlier than the creation", func(t *testing.T) {
		scope := scopedFor(t, a, map[string]int64{"tenant-a": T.Add(-48 * time.Hour).Unix()})
		check("configured", scope, "a-day-before", "same-second", "four-before", "six-before")
	})
	t.Run("10 a namespace filter chosen by the caller (auditNamespace)", func(t *testing.T) {
		scope := scopedFor(t, a, nil)
		q, params, err := buildAuditQuery(url.Values{"namespace": {"tenant-z"}, "auditNamespace": {"tenant-z"}}, scope, 0)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := queryAuditRecords(context.Background(), http.DefaultClient, cfg, q, params)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.User == "other-tenant" {
				t.Error("a namespace chosen by the caller must not widen the answer")
			}
		}
		if len(rows) != 2 {
			t.Errorf("the same limit applies: %d rows, want 2", len(rows))
		}
	})
}

// The cost of the new predicate on a table of CH_BENCH_ROWS rows, against the old namespace-only predicate.
func TestNamespaceSinceClickHouseCost(t *testing.T) {
	base := os.Getenv("CH_TEST_URL")
	rows, _ := strconv.Atoi(os.Getenv("CH_BENCH_ROWS"))
	if base == "" || rows <= 0 {
		t.Skip("CH_TEST_URL or CH_BENCH_ROWS not set")
	}
	cfg := config{clickhouseURL: base, clickhouseUser: "default"}
	chReset(t, base)
	chExec(t, base, fmt.Sprintf(`INSERT INTO krateo_audit (Timestamp, ServiceName, Body, LogAttributes)
SELECT now64(9) - toIntervalSecond(rand() %% 2592000), 'a', 'm',
       map('event.name','audit','k8s.namespace.name', concat('ns-', leftPad(toString(number %% 200), 3, '0')), 'user.name', 'u', 'outcome', 'success')
FROM numbers(%d)`, rows))
	chExec(t, base, "OPTIMIZE TABLE krateo_audit FINAL")
	oldFilter := "\n  AND LogAttributes['k8s.namespace.name'] IN {namespaces:Array(String)}"
	for _, count := range []int{1, 20, 50} {
		names := make([]string, 0, count)
		start := time.Now().Add(-10 * 24 * time.Hour).Unix()
		for i := 0; i < count; i++ {
			names = append(names, fmt.Sprintf("ns-%03d", i))
		}
		sort.Strings(names)
		scope := &nsScope{namespaces: names, since: map[string]int64{}}
		for i, n := range names {
			scope.since[n] = start + int64(i)*3600
		}
		newQ, newP, err := buildAuditQuery(url.Values{}, scope, 0)
		if err != nil {
			t.Fatal(err)
		}
		oldQ := strings.Replace(auditSQLTemplate, auditNamespacePredicatePlaceholder, oldFilter, 1)
		oldQ = strings.Replace(oldQ, auditWindowPredicatePlaceholder, "", 1)
		oldP := map[string]string{"limit": newP["limit"], "namespaces": newP["namespaces"]}
		timeIt := func(q string, p map[string]string) (time.Duration, int) {
			best := time.Hour
			n := 0
			for i := 0; i < 5; i++ {
				s := time.Now()
				r, err := queryAuditRecords(context.Background(), http.DefaultClient, cfg, q, p)
				if err != nil {
					t.Fatal(err)
				}
				if d := time.Since(s); d < best {
					best = d
				}
				n = len(r)
			}
			return best, n
		}
		od, on := timeIt(oldQ, oldP)
		nd, nn := timeIt(newQ, newP)
		if on == 0 || nn == 0 {
			t.Fatalf("the measurement needs rows to return: old %d, new %d", on, nn)
		}
		t.Logf("COST rows=%d namespaces=%d old(IN only): best of 5 = %v, %d rows returned; new(IN + min time + arrayExists): best of 5 = %v, %d rows returned", rows, count, od, on, nd, nn)
	}
}
