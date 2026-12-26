package main

// The live stream and rows that are stored late. A row's Timestamp is the time the collector saw the event; the row is stored seconds
// later, in a batch, and batches can overtake each other. fakeLogs is a stand-in for ClickHouse that reads the bounds, the position and the limit out of
// the poll query and answers from its rows, in order, so these tests hold for any query that asks with those bounds.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeLogRow struct {
	nanos   int64
	key     uint64
	message string
}

type fakeLogs struct {
	mu      sync.Mutex
	rows    []fakeLogRow
	queries int
	fail    map[int]bool // the n-th query (from 1) answers 500
}

var (
	reFrom  = regexp.MustCompile(`AND Timestamp >= toDateTime64\((\d+), 9\)`)
	reAfter = regexp.MustCompile(`\(Timestamp, cityHash64\(Timestamp, Body\)\) > \(fromUnixTimestamp64Nano\(toInt64\((\d+)\)\), (\d+)\)`)
	reLimit = regexp.MustCompile(`LIMIT (\d+)`)
)

func newFakeLogs(t *testing.T) (*fakeLogs, *httptest.Server) {
	t.Helper()
	f := &fakeLogs{fail: map[int]bool{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

// store adds a row with the event time sec (unix seconds) and a key of its own.
func (f *fakeLogs) store(sec int64, message string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(f.rows) + 1
	// A key that does not follow the order of arrival, as a hash does not.
	f.rows = append(f.rows, fakeLogRow{nanos: sec * 1e9, key: uint64(n) * 11400714819323198485, message: message})
}

func (f *fakeLogs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	q := string(b)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries++
	if f.fail[f.queries] {
		http.Error(w, "Code: 210. DB::NetException", http.StatusInternalServerError)
		return
	}
	from, limit := reFrom.FindStringSubmatch(q), reLimit.FindStringSubmatch(q)
	if from == nil || limit == nil {
		http.Error(w, "the fake does not know this query", http.StatusBadRequest)
		return
	}
	fromSec, _ := strconv.ParseInt(from[1], 10, 64)
	n, _ := strconv.Atoi(limit[1])
	var afterNanos int64
	var afterKey uint64
	if a := reAfter.FindStringSubmatch(q); a != nil {
		afterNanos, _ = strconv.ParseInt(a[1], 10, 64)
		afterKey, _ = strconv.ParseUint(a[2], 10, 64)
	}
	var hit []fakeLogRow
	for _, row := range f.rows {
		if row.nanos >= fromSec*1e9 && (row.nanos > afterNanos || (row.nanos == afterNanos && row.key > afterKey)) {
			hit = append(hit, row)
		}
	}
	sort.Slice(hit, func(i, j int) bool {
		if hit[i].nanos != hit[j].nanos {
			return hit[i].nanos < hit[j].nanos
		}
		return hit[i].key < hit[j].key
	})
	if len(hit) > n {
		hit = hit[:n]
	}
	for _, row := range hit {
		fmt.Fprintf(w, `{"ts_unix":%d,"ts_nanos":"%d","row_key":"%d","obj_namespace":"team-a","reason":"R","type":"Normal","message":"%s"}`+"\n",
			row.nanos/1e9, row.nanos, row.key, row.message)
	}
}

// taken empties the client's buffer and returns the messages of the events in it, in order.
func taken(t *testing.T, c *client) []string {
	t.Helper()
	var out []string
	for len(c.ch) > 0 {
		var evt SSEK8sEvent
		if err := json.Unmarshal((<-c.ch).data, &evt); err != nil {
			t.Fatal(err)
		}
		out = append(out, evt.Message)
	}
	return out
}

func wantTaken(t *testing.T, when string, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s: the client got %v, want %v", when, got, want)
	}
}

func liveFixture(t *testing.T) (*fakeLogs, *hub, *client, *poller) {
	t.Helper()
	f, srv := newFakeLogs(t)
	h := newHub()
	c := newClient("", nil)
	h.register(c)
	return f, h, c, newPoller(config{clickhouseURL: srv.URL}, h, nil, srv.Client())
}

// A batch ends inside a second: the rest of that second is stored after a poll has seen its first rows.
func TestLiveStream_RowOfASecondAlreadySeen(t *testing.T) {
	f, _, c, p := liveFixture(t)
	sec := time.Now().Unix() - 5
	f.store(sec, "first")
	p.poll(context.Background())
	wantTaken(t, "first poll", taken(t, c), "first")
	f.store(sec, "same-second")
	p.poll(context.Background())
	wantTaken(t, "second poll", taken(t, c), "same-second")
}

// Batches overtake each other: a row with an older Timestamp is stored after a newer one was sent.
func TestLiveStream_OlderRowStoredLate(t *testing.T) {
	f, _, c, p := liveFixture(t)
	sec := time.Now().Unix() - 2
	f.store(sec, "newer")
	p.poll(context.Background())
	wantTaken(t, "first poll", taken(t, c), "newer")
	f.store(sec-10, "older")
	p.poll(context.Background())
	wantTaken(t, "second poll", taken(t, c), "older")
}

// More rows in one second than one poll reads.
func TestLiveStream_FullPageInsideASecond(t *testing.T) {
	f, _, c, p := liveFixture(t)
	sec := time.Now().Unix() - 5
	const rows = 2*pollLimit + 100
	for i := 0; i < rows; i++ {
		f.store(sec, fmt.Sprintf("e%d", i))
	}
	seen := map[string]int{}
	for i := 0; i < 4; i++ {
		p.poll(context.Background())
		for _, m := range taken(t, c) {
			seen[m]++
		}
	}
	if len(seen) != rows {
		t.Fatalf("the client got %d of %d events", len(seen), rows)
	}
	for m, n := range seen {
		if n != 1 {
			t.Fatalf("event %s came %d times", m, n)
		}
	}
}

// What holds before and after: nothing is sent twice while polls repeat.
func TestLiveStream_NothingTwice(t *testing.T) {
	f, _, c, p := liveFixture(t)
	sec := time.Now().Unix() - 5
	f.store(sec, "a")
	f.store(sec+1, "b")
	p.poll(context.Background())
	wantTaken(t, "first poll", taken(t, c), "a", "b")
	for i := 0; i < 5; i++ {
		p.poll(context.Background())
		wantTaken(t, "a poll with nothing new", taken(t, c))
	}
}

// What holds before and after: the first client starts at most liveLookback back, and a client that joins an open stream gets nothing that was
// already sent.
func TestLiveStream_WhatANewClientGets(t *testing.T) {
	f, h, first, p := liveFixture(t)
	now := time.Now().Unix()
	f.store(now-300, "five-minutes-old")
	f.store(now-10, "ten-seconds-old")
	p.poll(context.Background())
	wantTaken(t, "the first client", taken(t, first), "ten-seconds-old")

	second := newClient("", nil)
	h.register(second)
	p.poll(context.Background())
	wantTaken(t, "a client that joins", taken(t, second))
	f.store(now, "new")
	p.poll(context.Background())
	wantTaken(t, "the first client", taken(t, first), "new")
	wantTaken(t, "a client that joins", taken(t, second), "new")
}
