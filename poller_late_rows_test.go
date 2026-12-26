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

// Two real repetitions of an event in the same second look the same to a client and are two rows: both arrive.
func TestLiveStream_RepetitionsStayApart(t *testing.T) {
	f, _, c, p := liveFixture(t)
	sec := time.Now().Unix() - 5
	f.store(sec, "again")
	f.store(sec, "again")
	p.poll(context.Background())
	wantTaken(t, "first poll", taken(t, c), "again", "again")
}

// A client that comes back after everybody had left gets what is new, not what was sent before.
func TestLiveStream_ReturnAfterAnIdleTime(t *testing.T) {
	f, h, c, p := liveFixture(t)
	now := time.Now()
	f.store(now.Unix()-5, "sent")
	p.tick(context.Background(), now)
	wantTaken(t, "first client", taken(t, c), "sent")
	h.unregister(c)
	p.tick(context.Background(), now.Add(3*time.Second))
	f.store(now.Unix()+2, "while-away")
	back := newClient("", nil)
	h.register(back)
	p.tick(context.Background(), now.Add(6*time.Second))
	wantTaken(t, "the client that is back", taken(t, back), "while-away")
}

// The bound of the overlap: a row that is stored more than liveOverlap behind the newest sent one is not on the stream.
func TestLiveStream_LaterThanTheOverlap(t *testing.T) {
	f, _, c, p := liveFixture(t)
	now := time.Now()
	f.store(now.Unix(), "a")
	p.pollAt(context.Background(), now)
	later := now.Add(60 * time.Second)
	f.store(later.Unix(), "b")
	p.pollAt(context.Background(), later)
	wantTaken(t, "the newest rows", taken(t, c), "a", "b")
	f.store(later.Unix()-31, "too-late")
	f.store(later.Unix()-30, "just-in-time")
	p.pollAt(context.Background(), later)
	wantTaken(t, "rows stored late", taken(t, c), "just-in-time")
}

// A row with a time in the future must not make the stream skip what comes next.
func TestLiveStream_RowFromTheFuture(t *testing.T) {
	f, _, c, p := liveFixture(t)
	now := time.Now()
	f.store(now.Unix()+3600, "future")
	p.pollAt(context.Background(), now)
	f.store(now.Unix(), "present")
	p.pollAt(context.Background(), now)
	wantTaken(t, "both", taken(t, c), "future", "present")
	p.pollAt(context.Background(), now.Add(time.Minute))
	wantTaken(t, "a minute later", taken(t, c))
}

// The overlap holds more rows than one page, all of them sent: a new row behind them still arrives in the next poll.
func TestLiveStream_NewRowBehindAFullOverlap(t *testing.T) {
	f, _, c, p := liveFixture(t)
	now := time.Now()
	const rows = 3 * pollLimit
	for i := 0; i < rows; i++ {
		f.store(now.Unix()-10, fmt.Sprintf("e%d", i))
	}
	for got := 0; got < rows; {
		n := len(taken2(t, c, p, now))
		if n == 0 {
			t.Fatalf("the stream stopped after %d of %d events", got, rows)
		}
		got += n
	}
	f.store(now.Unix()-5, "new")
	if got := taken2(t, c, p, now); len(got) != 1 || got[0] != "new" {
		t.Fatalf("after a full overlap the client got %d events, want the new one", len(got))
	}
}

func taken2(t *testing.T, c *client, p *poller, now time.Time) []string {
	t.Helper()
	p.pollAt(context.Background(), now)
	return taken(t, c)
}

// An overlap with more rows than maxPollPages pages hold: the poll goes on where it stopped, so it does not read the same pages for ever.
func TestLiveStream_OverlapLongerThanOnePoll(t *testing.T) {
	f, _, c, p := liveFixture(t)
	now := time.Now()
	const rows = maxPollPages*pollLimit + 200
	for i := 0; i < rows; i++ {
		f.store(now.Unix()-10, fmt.Sprintf("e%d", i))
	}
	for i := 0; i < maxPollPages+1; i++ {
		taken2(t, c, p, now)
	}
	f.store(now.Unix(), "new")
	var got []string
	for i := 0; i < 3; i++ {
		got = append(got, taken2(t, c, p, now)...)
	}
	wantTaken(t, "after a very full overlap", got, "new")
}

// After a failed query the stream goes on where it was, also between two pages.
func TestLiveStream_FailedQuery(t *testing.T) {
	f, _, c, p := liveFixture(t)
	now := time.Now()
	for i := 0; i < pollLimit; i++ {
		f.store(now.Unix()-10, fmt.Sprintf("e%d", i))
	}
	f.store(now.Unix()-9, "last")
	f.fail[1], f.fail[3] = true, true
	if got := taken2(t, c, p, now); len(got) != 0 {
		t.Fatalf("a failed poll sent %d events", len(got))
	}
	if got := taken2(t, c, p, now); len(got) != pollLimit {
		t.Fatalf("the page before the failed one: %d events, want %d", len(got), pollLimit)
	}
	wantTaken(t, "the poll after", taken2(t, c, p, now), "last")
	wantTaken(t, "and nothing again", taken2(t, c, p, now))
}

// The memory of what was sent is bounded in time (the overlap) and in number (maxSentRows), and a row that was sent never comes back.
func TestLiveStream_MemoryIsBounded(t *testing.T) {
	p := newPoller(config{}, newHub(), nil, nil)
	now := time.Now().Unix()
	p.sent[1], p.sent[2] = now-100, now
	p.moveFrom(now - 30)
	if _, old := p.sent[1]; old || len(p.sent) != 1 {
		t.Fatalf("rows before the overlap are kept: %v", p.sent)
	}
	p.sent = map[uint64]int64{}
	for i := 0; i < maxSentRows+500; i++ {
		p.sent[uint64(i)] = now - 20 + int64(i/2000) // 2000 rows a second, the oldest first
	}
	p.moveFrom(now - 30)
	if len(p.sent) > maxSentRows || len(p.sent) < maxSentRows-2000 {
		t.Fatalf("%d rows are kept, want at most %d", len(p.sent), maxSentRows)
	}
	for _, sec := range p.sent {
		if sec < p.from {
			t.Fatalf("a row of second %d is kept, the stream starts at %d", sec, p.from)
		}
	}
	if p.from != now-19 {
		t.Fatalf("the stream starts at %d, want %d: the second that does not fit goes as a whole", p.from, now-19)
	}
}
