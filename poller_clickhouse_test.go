package main

// The poll query against a real ClickHouse: the row key, the position inside a second, and what the index reads. Skipped unless CH_TEST_URL is set (see
// namespace_since_clickhouse_test.go).

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func chEvent(t *testing.T, base string, nanos int64, version int, message string) {
	t.Helper()
	body := fmt.Sprintf(`{"type":"MODIFIED","object":{"metadata":{"uid":"u-1","resourceVersion":"%d"},"count":%d,"reason":"R","message":"%s","type":"Normal","involvedObject":{"namespace":"team-a","name":"x","kind":"Pod"}}}`, version, version, message)
	chExec(t, base, fmt.Sprintf(`INSERT INTO otel_logs (Timestamp, ServiceName, Body, ResourceAttributes) VALUES (fromUnixTimestamp64Nano(toInt64(%d)), 'k8s', '%s', map('telemetry.source','k8s-events'))`, nanos, body))
}

func TestPollClickHouse(t *testing.T) {
	base := chURL(t)
	for _, form := range chLogsForms {
		t.Run(form.name, func(t *testing.T) { testPollClickHouse(t, base, form.keys) })
	}
}

func testPollClickHouse(t *testing.T, base, keys string) {
	chResetLogs(t, base, keys)
	h := newHub()
	c := newClient("", nil)
	h.register(c)
	p := newPoller(config{clickhouseURL: base, clickhouseUser: "default"}, h, nil, http.DefaultClient)
	now := time.Now()
	sec := (now.Unix() - 5) * 1e9

	chEvent(t, base, sec+100, 1, "first")
	wantTaken(t, "one row", taken2(t, c, p, now), "first")
	chEvent(t, base, sec+100, 2, "again")
	chEvent(t, base, sec+50, 3, "earlier")
	wantTaken(t, "the same nanosecond, another version of the event, and an earlier one", taken2(t, c, p, now), "earlier", "again")
	chEvent(t, base, sec+100, 2, "again")
	wantTaken(t, "the same notification stored twice", taken2(t, c, p, now))

	// 1200 rows in one nanosecond: pages end between rows that differ only in their key.
	chExec(t, base, fmt.Sprintf(`INSERT INTO otel_logs (Timestamp, ServiceName, Body, ResourceAttributes)
		SELECT fromUnixTimestamp64Nano(toInt64(%d)), 'k8s', concat('{"object":{"reason":"R","message":"m', toString(number), '"}}'), map('telemetry.source','k8s-events') FROM numbers(1200)`, sec+200))
	seen := map[string]int{}
	for i := 0; i < 4; i++ {
		for _, m := range taken2(t, c, p, now) {
			seen[m]++
		}
	}
	if len(seen) != 1200 {
		t.Fatalf("%d of 1200 rows of one nanosecond arrived", len(seen))
	}
	for m, n := range seen {
		if n != 1 {
			t.Fatalf("%s arrived %d times", m, n)
		}
	}
}

// Three days of events, two million rows: a poll reads a few granules, not the table.
func TestPollClickHouse_ReadsTheNewestGranules(t *testing.T) {
	base := chURL(t)
	for _, form := range chLogsForms {
		t.Run(form.name, func(t *testing.T) { testPollReadsTheNewestGranules(t, base, form.keys) })
	}
}

func testPollReadsTheNewestGranules(t *testing.T, base, keys string) {
	chResetLogs(t, base, keys)
	now := time.Now().Unix()
	const rows = 2000000
	chExec(t, base, fmt.Sprintf(`INSERT INTO otel_logs (Timestamp, ServiceName, Body, ResourceAttributes)
		SELECT toDateTime64(%d - intDiv(number * 259200, %d), 9), 'k8s', '{"object":{"reason":"R"}}', map('telemetry.source','k8s-events') FROM numbers(%d)`, now, rows, rows))
	chExec(t, base, "OPTIMIZE TABLE otel_logs FINAL")
	granules := func(q string) int {
		q = strings.Replace(q, "FORMAT JSONEachRow", "", 1)
		out := chExec(t, base, "EXPLAIN ESTIMATE "+q+" FORMAT TSV")
		n := 0
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			f := strings.Split(line, "\t")
			m, err := strconv.Atoi(f[len(f)-1])
			if err != nil {
				t.Fatalf("EXPLAIN ESTIMATE: %q", out)
			}
			n += m
		}
		return n
	}
	q := pollQuery(now-int64(liveOverlap/time.Second), rowPos{})
	if n := granules(q); n < 1 || n > 4 {
		t.Fatalf("a poll reads %d granules of about %d, want 1 to 4", n, rows/8192)
	}
	// Control: without the time predicates the same count is the whole table.
	all := regexp.MustCompile(`AND (TimestampTime|Timestamp) >= [^\n]*\n`).ReplaceAllString(q, "\n")
	if n := granules(all); n < 100 {
		t.Fatalf("control: without the time bounds %d granules, want at least 100", n)
	}
	if _, err := queryClickHouse(context.Background(), http.DefaultClient, config{clickhouseURL: base, clickhouseUser: "default"}, q, nil); err != nil {
		t.Fatal(err)
	}
}
