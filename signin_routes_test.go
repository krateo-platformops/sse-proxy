package main

// The sign-in check on every route that takes a token, and what is remembered of its answers.

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krateo-platformops/plumbing/jwtutil"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// clockOf gives c a clock that a test can move forward.
func clockOf(c *signInChecker) func(time.Duration) {
	var off atomic.Int64
	c.now = func() time.Time { return time.Now().Add(time.Duration(off.Load())) }
	return func(d time.Duration) { off.Add(int64(d)) }
}

func getRoute(h http.Handler, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return serveOnce(h, r)
}

func noSignInAnswer(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusServiceUnavailable && strings.Contains(w.Body.String(), "sign-in check") && w.Header().Get("Retry-After") == "5"
}

func sessionEndedBody(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/session_ended_401.json")
	if err != nil || len(b) == 0 {
		t.Fatalf("fixture: %v", err)
	}
	return string(b)
}

var ordinaryRoutes = []string{"/events", "/audit", "/openapi.json"}

// signInPaths is one request path for each pattern buildMux registers. A new route must be added, and is
// then asked for the check like every other.
var signInPaths = map[string]string{
	"/events": "/events", "/audit": "/audit", "/openapi.json": "/openapi.json",
	"/notifications": "/notifications", "/notifications/": "/notifications/x", "/health": "/health",
}

func TestSignInRoutes_EveryRouteThatTakesATokenRefusesAnEndedOne(t *testing.T) {
	_, routes := buildMux(config{}, testAuthConfig(), newHub(), &http.Client{Transport: emptyJSONTransport{}}, nil, nil)
	want := sessionEndedBody(t)
	seen := 0
	for _, rt := range routes {
		path, ok := signInPaths[rt.pattern]
		if !ok {
			t.Fatalf("route %s has no path in signInPaths", rt.pattern)
		}
		f := newFakeSignIn(t, "ended")
		w := getRoute(signInRouter(authWith(testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8))), path, mintFor(t, "alice", time.Hour))
		if !rt.authenticated {
			if w.Code != http.StatusOK || f.requests.Load() != 0 {
				t.Errorf("%s takes no token: status %d after %d questions, want 200 and none", path, w.Code, f.requests.Load())
			}
			continue
		}
		seen++
		if w.Code != http.StatusUnauthorized || w.Body.String() != want || w.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Errorf("%s with an ended token: %d %q, want the other end's 401 byte for byte", path, w.Code, w.Body.String())
		}
	}
	if seen != 5 {
		t.Fatalf("%d routes with a token were tried, want 5", seen)
	}
}

// A token that counts gets what it gets without the check; the proof can come with the 400 or with the 401.
func TestSignInRoutes_ATokenThatCountsGetsTheSameAnswerAsWithoutTheCheck(t *testing.T) {
	tok := mintFor(t, "alice", time.Hour)
	for _, mode := range []string{"clear", "named"} {
		for _, path := range ordinaryRoutes {
			f := newFakeSignIn(t, mode)
			got := getRoute(signInRouter(authWith(testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8))), path, tok)
			plain := getRoute(signInRouter(testAuthConfig()), path, tok)
			if got.Code != plain.Code || got.Body.String() != plain.Body.String() || f.requests.Load() != 1 {
				t.Errorf("%s %s: %d after %d questions, without the check %d", mode, path, got.Code, f.requests.Load(), plain.Code)
			}
			if path != "/audit" && got.Code != http.StatusOK { // /audit refuses to run without scoping
				t.Errorf("%s %s: status %d, want 200", mode, path, got.Code)
			}
		}
	}
}

func TestSignInRoutes_ATokenMadeOutToThisProxyIsAskedAboutAndAForeignOneIsNot(t *testing.T) {
	f := newFakeSignIn(t, "named")
	a := audienceAuth(ownAudience)
	a.signIn = testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	h := signInRouter(a)
	if w := getRoute(h, "/events", signAud(t, foreignAudience, time.Hour)); w.Code != http.StatusUnauthorized || w.Body.String() != audienceRefusedBody || f.requests.Load() != 0 {
		t.Fatalf("a foreign token: %d after %d questions, want the audience refusal and none", w.Code, f.requests.Load())
	}
	own := signAud(t, ownAudience, time.Hour)
	if w := getRoute(h, "/events", own); w.Code != http.StatusOK {
		t.Fatalf("a token for this proxy that counts: %d", w.Code)
	}
	f.set("cause=TokenAudienceMismatch") // the same 401 without the proof
	if w := getRoute(h, "/events", signAud(t, ownAudience, 2*time.Hour)); !noSignInAnswer(w) {
		t.Fatalf("without the proof: %d, want 503", w.Code)
	}
}

func TestSignInRoutes_NoClearAnswerIs503(t *testing.T) {
	for _, mode := range []string{"500", "404", "other400", "oldtext", "oldhdr", "wrongvalue", "twice", "namedother", "namedtwo", "200current",
		"503current", "nosecret403", "nosecrettwo", "nosecretother", "blocked403", "blockedtwo", "blockedother", "signinunknown", "nocause401", "cause=TokenMissing", "malformed401", "stream", "hang", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeSignIn(t, mode)
			h := signInRouter(authWith(testSignInChecker(t, f, time.Second, time.Minute, 300*time.Millisecond, 8)))
			for i, path := range ordinaryRoutes {
				start := time.Now()
				if w := getRoute(h, path, mintFor(t, "user"+strconv.Itoa(i), time.Hour)); !noSignInAnswer(w) {
					t.Fatalf("%s: %d %q, want the 503 of the check", path, w.Code, w.Body.String())
				}
				if d := time.Since(start); d > 1500*time.Millisecond {
					t.Fatalf("%s took %s, the limit is 1 s", path, d)
				}
			}
			if f.requests.Load() == 0 || f.requests.Load() > 6 {
				t.Fatalf("%d questions for three tokens, want 1 or 2 each", f.requests.Load())
			}
		})
	}
}

func TestSignInRoutes_AnAnswerIsSharedForFiveSecondsFromTheStartOfItsQuestion(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
	move := clockOf(c)
	h := signInRouter(authWith(c))
	tok := mintFor(t, "alice", time.Hour)
	get := func() int { return getRoute(h, "/events", tok).Code }
	if get() != http.StatusOK {
		t.Fatal("the first read failed")
	}
	f.endedTok.Store(tok, true)
	move(4500 * time.Millisecond)
	if code := get(); code != http.StatusOK || f.requests.Load() != 1 {
		t.Fatalf("after 4.5 s: %d and %d questions, want the shared answer", code, f.requests.Load())
	}
	move(600 * time.Millisecond)
	if code := get(); code != http.StatusUnauthorized || f.requests.Load() != 2 {
		t.Fatalf("after 5.1 s: %d and %d questions, want a new question and the 401", code, f.requests.Load())
	}

	// from the START: a question that takes 700 ms leaves 4.3 s
	f2 := newFakeSignIn(t, "clear")
	f2.delay.Store(int64(700 * time.Millisecond))
	c2 := testSignInChecker(t, f2, time.Minute, time.Minute, 2*time.Second, 8)
	move2 := clockOf(c2)
	h2 := signInRouter(authWith(c2))
	if w := getRoute(h2, "/events", tok); w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	move2(4500 * time.Millisecond) // 5.2 s after the start, 4.5 s after the answer
	getRoute(h2, "/events", tok)
	if n := f2.requests.Load(); n != 2 {
		t.Fatalf("%d questions, want 2: the age counts from the start of the question", n)
	}
}

func TestSignInRoutes_ABurstOfOneTokenIsOneQuestion(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	f.delay.Store(int64(100 * time.Millisecond))
	h := signInRouter(authWith(testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)))
	tok := mintFor(t, "alice", time.Hour)
	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if getRoute(h, ordinaryRoutes[i%3], tok).Code == http.StatusUnauthorized {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := f.requests.Load(); n != 1 || bad.Load() != 0 {
		t.Fatalf("50 calls asked %d questions and %d were refused, want 1 and 0", n, bad.Load())
	}
}

// When nobody answers, a "counts" goes on until it is 30 s old, however often it is used.
func TestSignInRoutes_WithoutAnAnswerAnOlderCountsGoesOnForThirtySeconds(t *testing.T) {
	for _, mode := range []string{"500", "signinunknown", "503current"} { // each is "cannot tell"
		t.Run(mode, func(t *testing.T) { olderCountsGoesOn(t, mode) })
	}
}

func olderCountsGoesOn(t *testing.T, mode string) {
	t.Helper()
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 300*time.Millisecond, 8)
	move := clockOf(c)
	h := signInRouter(authWith(c))
	tok := mintFor(t, "alice", time.Hour)
	start := c.now()
	if w := getRoute(h, "/events", tok); w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	f.set(mode)
	for {
		w := getRoute(h, "/events", tok)
		age := c.now().Sub(start)
		if age < 29500*time.Millisecond && w.Code != http.StatusOK {
			t.Fatalf("%s after the last answer: %d, want 200", age, w.Code)
		}
		if age > 31*time.Second {
			if !noSignInAnswer(w) {
				t.Fatalf("%s after the last answer: %d, want 503 although it was used all the time", age, w.Code)
			}
			break
		}
		move(time.Second)
	}
	if w := getRoute(h, "/events", mintFor(t, "bob", time.Hour)); !noSignInAnswer(w) {
		t.Fatalf("a token nobody ever answered for: %d, want 503", w.Code)
	}
	f.set("clear")
	move(3 * time.Second)
	if w := getRoute(h, "/events", tok); w.Code != http.StatusOK {
		t.Fatalf("once the other end answers again: %d, want 200", w.Code)
	}
}

// Both services start together: nothing is remembered and nobody answers, then somebody does.
func TestSignInRoutes_AFreshStartWithoutAnAnswerIs503ThenServes(t *testing.T) {
	f := newFakeSignIn(t, "503current")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 300*time.Millisecond, 8)
	move := clockOf(c)
	h := signInRouter(authWith(c))
	tok := mintFor(t, "alice", time.Hour)
	if w := getRoute(h, "/events", tok); !noSignInAnswer(w) {
		t.Fatalf("status %d, want 503", w.Code)
	}
	asked := f.requests.Load()
	if w := getRoute(h, "/events", tok); !noSignInAnswer(w) || f.requests.Load() != asked {
		t.Fatalf("right after it: %d and %d more questions, want 503 without a question", w.Code, f.requests.Load()-asked)
	}
	f.set("clear")
	move(2100 * time.Millisecond)
	if w := getRoute(h, "/events", tok); w.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", w.Code)
	}
}

func TestSignInRoutes_SessionEndedIsFinalUntilTheTokenExpires(t *testing.T) {
	f := newFakeSignIn(t, "ended")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
	move := clockOf(c)
	h := signInRouter(authWith(c))
	tok := mintFor(t, "alice", time.Hour)
	want := sessionEndedBody(t)
	getRoute(h, "/events", tok)
	f.set("clear") // another replica that has not seen the end
	for _, d := range []time.Duration{0, 6 * time.Second, 61 * time.Second, 57 * time.Minute} {
		move(d)
		getRoute(h, "/events", mintFor(t, "other"+d.String(), 3*time.Hour)) // lets the table be swept
		for _, path := range []string{"/events", "/audit", "/openapi.json", "/notifications"} {
			if w := getRoute(h, path, tok); w.Code != http.StatusUnauthorized || w.Body.String() != want {
				t.Fatalf("%s, %s later: %d, want the 401 it got before", path, d, w.Code)
			}
		}
	}
	// an answer that is already on its way does not undo it either
	e := c.acquire(tok, time.Now().Add(time.Hour))
	defer c.release(e)
	if a := recordAt(c, e, c.now().Add(time.Second), signInAnswer{kind: signInClear}); a.kind != signInRefused {
		t.Fatal("a later \"counts\" replaced SessionEnded")
	}
	move(5 * time.Minute) // past exp
	c.mu.Lock()
	c.sweep(c.now())
	_, kept := c.memos[signInKey(tok)]
	c.mu.Unlock()
	if kept {
		t.Fatal("the answer is kept although the token has expired")
	}
}

// The other causes can pass: a clock that is behind refuses a new token for a few seconds.
func TestSignInRoutes_AnotherEndingCauseIsSharedForFiveSecondsAndCanPass(t *testing.T) {
	for _, cause := range []string{"TokenInvalid", "TokenExpired", "KeyNotPublished"} {
		f := newFakeSignIn(t, "cause="+cause)
		c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
		move := clockOf(c)
		h := signInRouter(authWith(c))
		tok := mintFor(t, "alice", time.Hour)
		if w := getRoute(h, "/events", tok); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: %d, want 401 at once", cause, w.Code)
		}
		f.set("clear")
		if w := getRoute(h, "/events", tok); w.Code != http.StatusUnauthorized || f.requests.Load() != 1 {
			t.Fatalf("%s right after it: %d after %d questions, want the shared 401", cause, w.Code, f.requests.Load())
		}
		move(6 * time.Second)
		if w := getRoute(h, "/events", tok); w.Code != http.StatusOK {
			t.Fatalf("%s, then \"counts\" 6 s later: %d, want 200", cause, w.Code)
		}
		// and a stream of that token opens and stays
		ctx, cancel := context.WithCancel(context.Background())
		w, done := serveStream(h, openRequest(tok).WithContext(ctx))
		waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
		time.Sleep(100 * time.Millisecond)
		cancel()
		<-done
		if strings.Contains(w.String(), "sign-in ended") {
			t.Fatalf("%s: the stream was ended by an answer that a later one had replaced", cause)
		}
	}
}

func TestSignInRoutes_AnAnswerToAnOlderQuestionReplacesNothing(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
	exp := time.Now().Add(time.Hour)
	e := c.acquire("a token", exp)
	defer c.release(e)
	t0 := c.now()
	passing := signInAnswer{kind: signInRefused, cause: "TokenInvalid"}
	recordAt(c, e, t0, passing)
	if a := recordAt(c, e, t0.Add(-time.Second), signInAnswer{kind: signInClear}); a.kind != signInRefused {
		t.Fatal("an older \"counts\" replaced a newer refusal")
	}
	if a, ok := c.remembered(e.key); !ok || a.kind != signInRefused {
		t.Fatalf("remembered %v %v, want the newer refusal", a.kind, ok)
	}
	recordAt(c, e, t0.Add(time.Second), signInAnswer{kind: signInClear})
	if a := recordAt(c, e, t0, passing); a.kind != signInClear {
		t.Fatal("an older refusal that can pass replaced a newer \"counts\"")
	}
	if a := recordAt(c, e, t0, signInAnswer{kind: signInRefused, cause: "SessionEnded"}); !a.final() {
		t.Fatal("SessionEnded must hold whenever its question began")
	}
	if a, _ := c.remembered(e.key); !a.final() {
		t.Fatal("SessionEnded was not remembered")
	}
}

func TestSignInRoutes_AFullTableKeepsWhatIsFinal(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
	c.maxMemos = 10
	h := signInRouter(authWith(c))
	gone := mintFor(t, "gone", time.Hour)
	f.endedTok.Store(gone, true)
	getRoute(h, "/events", gone)
	f.endedTok.Delete(gone) // from now on the other end would let it in
	for i := 0; i < 40; i++ {
		if w := getRoute(h, "/events", mintFor(t, "user"+strconv.Itoa(i), time.Hour)); w.Code != http.StatusOK {
			t.Fatalf("user %d: %d", i, w.Code)
		}
	}
	c.mu.Lock()
	n := len(c.memos)
	c.mu.Unlock()
	if n > 10 {
		t.Fatalf("%d answers are remembered, want at most 10", n)
	}
	if w := getRoute(h, "/events", gone); w.Code != http.StatusUnauthorized {
		t.Fatalf("the ended token was pushed out of the full table: %d", w.Code)
	}
	// full of final answers: a new token is served and not remembered, a new end still is
	for i := 0; i < 12; i++ {
		tok := mintFor(t, "ended"+strconv.Itoa(i), time.Hour)
		f.endedTok.Store(tok, true)
		getRoute(h, "/events", tok)
		f.endedTok.Delete(tok)
		if w := getRoute(h, "/events", tok); w.Code != http.StatusUnauthorized {
			t.Fatalf("end %d was not remembered in a full table: %d", i, w.Code)
		}
	}
	late := mintFor(t, "late", time.Hour)
	before := f.requests.Load()
	for i := 0; i < 2; i++ {
		if w := getRoute(h, "/events", late); w.Code != http.StatusOK {
			t.Fatalf("a new token with a table full of ends: %d", w.Code)
		}
	}
	if d := f.requests.Load() - before; d != 2 {
		t.Fatalf("%d questions, want 2: there was no place to remember the answer", d)
	}
}

func TestSignInRoutes_AnEndSeenOnAnOrdinaryRouteEndsTheOpenStreams(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Hour, 2*time.Hour, 2*time.Second, 8) // the loop does not ask during the test
	move := clockOf(c)
	h := signInRouter(authWith(c))
	tok := mintFor(t, "alice", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, done := serveStream(h, openRequest(tok).WithContext(ctx))
	waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	f.endedTok.Store(tok, true)
	move(6 * time.Second)
	if r := getRoute(h, "/events", tok); r.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", r.Code)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the stream is still open")
	}
	if !strings.HasSuffix(w.String(), ": sign-in ended\n\n") {
		t.Fatalf("body %q", w.String())
	}
}

// Ordinary calls that wait for an answer do not keep a stream from opening, and the other way round.
func TestSignInRoutes_StreamsAndOrdinaryRoutesHaveTheirOwnPlaces(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 1)
	h := signInRouter(authWith(c))
	for i := 0; i < cap(c.semOrdinary); i++ {
		c.semOrdinary <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	w, done := serveStream(h, openRequest(mintFor(t, "alice", time.Hour)).WithContext(ctx))
	waitFor(t, "a stream while every ordinary place is taken", time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	cancel()
	<-done
	for i := 0; i < cap(c.semOrdinary); i++ {
		<-c.semOrdinary
	}
	c.sem <- struct{}{}
	defer func() { <-c.sem }()
	if r := getRoute(h, "/events", mintFor(t, "bob", time.Hour)); r.Code != http.StatusOK {
		t.Fatalf("an ordinary read while every stream place is taken: %d", r.Code)
	}
}

func TestSignInRoutes_AnOpenStreamAsksAgainSoonAfterAnUnknownAnswer(t *testing.T) {
	if signInAskAgain != 5*time.Second || defaultSignInCheckGiveUpAfter != time.Minute || signInGrace != 30*time.Second || signInShareFor != 5*time.Second {
		t.Fatal("the documented times have changed: docs/configuration.md must change with them")
	}
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 7*time.Second, time.Minute, 300*time.Millisecond, 8)
	w, done, cancel := openStream(t, c, time.Hour)
	defer cancel()
	f.set("500")
	waitFor(t, "two questions after the first", 15*time.Second, func() bool { return f.requests.Load() >= 3 })
	select {
	case <-done:
		t.Fatalf("the stream ended before the give-up time: %q", w.String())
	default:
	}
}

func TestSignInRoutes_TheTokenIsNotKeptOnceNobodyNeedsIt(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
	getRoute(signInRouter(authWith(c)), "/events", mintFor(t, "alice", time.Hour))
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) != 0 || len(c.memos) != 1 {
		t.Fatalf("%d entries (they hold the token) and %d answers, want 0 and 1", len(c.entries), len(c.memos))
	}
}

// An end belongs to the token, not to the person: a token of a later sign-in is accepted at once.
func TestSignInRoutes_ANewTokenOfTheSamePersonIsAcceptedAtOnce(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	h := signInRouter(authWith(testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)))
	old, next := mintFor(t, "alice", time.Hour), mintFor(t, "alice", 2*time.Hour)
	f.endedTok.Store(old, true)
	for i := 0; i < 2; i++ {
		if w := getRoute(h, "/events", old); w.Code != http.StatusUnauthorized {
			t.Fatalf("the token from before the end: %d, want 401", w.Code)
		}
		if w := getRoute(h, "/events", next); w.Code != http.StatusOK {
			t.Fatalf("the token of the new sign-in: %d, want 200", w.Code)
		}
	}
}

// tokenIssued is a token of alice with the given iat; nil leaves it out.
func tokenIssued(t *testing.T, iat *time.Time) string {
	t.Helper()
	claims := map[string]any{"username": "alice-the-person", "groups": []string{"devs"}, "sub": "alice-the-person", "exp": time.Now().Add(time.Hour).Unix()}
	if iat != nil {
		claims["iat"] = iat.Unix()
	}
	return signTheseClaims(t, claims)
}

func TestSignInRoutes_NoKnownSignInIs503ForANewTokenAndThe401PassedOnForAnOlderOne(t *testing.T) {
	at := func(d time.Duration) *time.Time { x := time.Now().Add(-d); return &x }
	for name, c := range map[string]struct {
		iat  *time.Time
		want int
	}{"new": {at(time.Second), 503}, "25 s": {at(25 * time.Second), 503}, "32 s": {at(32 * time.Second), 401}, "without iat": {nil, 401}} {
		for _, path := range []string{"/events", "/audit", "/openapi.json", "/notifications", "/notifications/x"} {
			f := newFakeSignIn(t, "nosecret")
			chk := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
			move := clockOf(chk)
			h := signInRouter(authWith(chk))
			tok := tokenIssued(t, c.iat)
			w := getRoute(h, path, tok)
			body := w.Body.String()
			if w.Code != c.want {
				t.Fatalf("%s %s: %d, want %d", name, path, w.Code, c.want)
			}
			if c.want == 503 && (w.Header().Get("Retry-After") != "5" || strings.Contains(body, signInNoSecretCause) || w.Header().Get("WWW-Authenticate") != "") {
				t.Fatalf("%s %s: Retry-After %q, body %q; want 5 and nothing of the other end's 401", name, path, w.Header().Get("Retry-After"), body)
			}
			if c.want == 401 && !isNoSecret(w) {
				t.Fatalf("%s %s: %q, want the other end's 401 byte for byte", name, path, body)
			}
			if strings.HasPrefix(path, "/notifications") {
				continue
			}
			f.set("clear")
			move(3 * time.Second)
			plain := getRoute(signInRouter(testAuthConfig()), path, tok)
			if w := getRoute(h, path, tok); w.Code != plain.Code || w.Body.String() != plain.Body.String() {
				t.Fatalf("%s %s, then \"current\" after 3 s: %d, want %d", name, path, w.Code, plain.Code)
			}
		}
	}
}

func isNoSecret(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusUnauthorized && w.Body.String() == signInNoSecretBody && w.Header().Get("WWW-Authenticate") == `Bearer error="invalid_token"` && w.Header().Get("Retry-After") == ""
}

// The other end has answered: an older "counts" does not go on, and nothing is kept.
func TestSignInRoutes_NoKnownSignInEndsTheUseOfAnOlderCounts(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 300*time.Millisecond, 8)
	move := clockOf(c)
	h := signInRouter(authWith(c))
	tok := tokenIssued(t, nil)
	if w := getRoute(h, "/events", tok); w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	f.set("nosecret")
	move(6 * time.Second)
	if w := getRoute(h, "/events", tok); !isNoSecret(w) {
		t.Fatalf("6 s after \"counts\": %d, want the other end's 401", w.Code)
	}
	asked := f.requests.Load()
	if w := getRoute(h, "/events", tok); !isNoSecret(w) || f.requests.Load() != asked {
		t.Fatalf("right after it: %d after %d more questions, want the shared 401", w.Code, f.requests.Load()-asked)
	}
	f.set("500")
	move(3 * time.Second)
	if w := getRoute(h, "/events", tok); !noSignInAnswer(w) {
		t.Fatalf("then nobody answers: %d, want 503 and not the \"counts\" of 9 s ago", w.Code)
	}
}

func TestSignInRoutes_NoKnownSignInEndsAStreamOnlyTheSecondTime(t *testing.T) {
	for _, second := range []string{"nosecret", "clear"} {
		t.Run(second, func(t *testing.T) {
			f := newFakeSignIn(t, "clear")
			c := testSignInChecker(t, f, 200*time.Millisecond, time.Minute, time.Second, 8)
			w, done, cancel := openStream(t, c, time.Hour)
			defer cancel()
			f.set("nosecret")
			waitFor(t, "the first such answer", 3*time.Second, func() bool {
				c.mu.Lock()
				defer c.mu.Unlock()
				for _, e := range c.entries {
					return !e.noSecret.IsZero()
				}
				return false
			})
			f.set(second)
			select {
			case <-done:
				t.Fatalf("the stream ended on the first answer: %q", w.String())
			case <-time.After(4500 * time.Millisecond):
			}
			if second == "clear" {
				waitFor(t, "\"counts\" to start the count anew", 3*time.Second, func() bool {
					c.mu.Lock()
					defer c.mu.Unlock()
					for _, e := range c.entries {
						return e.noSecret.IsZero()
					}
					return false
				})
				select {
				case <-done:
					t.Fatalf("the stream ended after \"counts\": %q", w.String())
				case <-time.After(time.Second):
				}
				return
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("the stream is open after two such answers 5 s apart")
			}
			if !strings.HasSuffix(w.String(), ": no sign-in found\n\n") {
				t.Fatalf("body %q", w.String())
			}
		})
	}
}

func TestSignInRoutes_NoKnownSignInHasALogLineWithoutNameOrToken(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	f := newFakeSignIn(t, "nosecret")
	h := signInRouter(authWith(testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)))
	tok := tokenIssued(t, nil)
	for i := 0; i < 3; i++ {
		getRoute(h, "/events", tok)
	}
	out := buf.String()
	if strings.Count(out, "knows no sign-in of the token's person") != 1 || !strings.Contains(out, "status=401") {
		t.Fatalf("want one line in a minute, with the status: %q", out)
	}
	if strings.Contains(out, tok) || strings.Contains(out, "alice-the-person") {
		t.Fatal("the log names the person or holds the token")
	}
}

func isBlocked(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusServiceUnavailable && w.Body.String() == signInBlockedBody && w.Header().Get("Retry-After") == "5"
}

// "Blocked" is an answer: an older "counts" does not go on, neither at once nor when nobody answers later.
func TestSignInRoutes_BlockedEndsTheUseOfAnOlderCounts(t *testing.T) {
	for _, path := range ordinaryRoutes {
		f := newFakeSignIn(t, "clear")
		c := testSignInChecker(t, f, time.Minute, time.Minute, 300*time.Millisecond, 8)
		move := clockOf(c)
		h := signInRouter(authWith(c))
		tok := mintFor(t, "alice", time.Hour)
		plain := getRoute(signInRouter(testAuthConfig()), path, tok)
		if w := getRoute(h, path, tok); w.Code != plain.Code || w.Body.String() != plain.Body.String() {
			t.Fatalf("%s: status %d", path, w.Code)
		}
		f.set("blocked")
		move(6 * time.Second)
		if w := getRoute(h, path, tok); !isBlocked(w) {
			t.Fatalf("%s 6 s after \"counts\": %d %q, want the 503 of the block", path, w.Code, w.Body.String())
		}
		asked := f.requests.Load()
		if w := getRoute(h, path, tok); !isBlocked(w) || f.requests.Load() != asked {
			t.Fatalf("%s right after it: %d after %d more questions, want the shared answer", path, w.Code, f.requests.Load()-asked)
		}
		f.set("500")
		move(3 * time.Second)
		if w := getRoute(h, path, tok); !noSignInAnswer(w) {
			t.Fatalf("%s, then nobody answers: %d, want 503 and not the \"counts\" of 9 s ago", path, w.Code)
		}
	}
}

func TestSignInRoutes_BlockedEndsTheOpenStreamsAtOnce(t *testing.T) {
	for _, by := range []string{"the stream's own question", "an ordinary route"} {
		t.Run(by, func(t *testing.T) {
			f := newFakeSignIn(t, "clear")
			interval := 200 * time.Millisecond
			if by == "an ordinary route" {
				interval = time.Hour
			}
			c := testSignInChecker(t, f, interval, 2*time.Hour, time.Second, 8)
			move := clockOf(c)
			h := signInRouter(authWith(c))
			tok := mintFor(t, "alice", time.Hour)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			w, done := serveStream(h, openRequest(tok).WithContext(ctx))
			waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
			f.set("blocked")
			if by == "an ordinary route" {
				move(6 * time.Second)
				if r := getRoute(h, "/events", tok); !isBlocked(r) {
					t.Fatalf("status %d", r.Code)
				}
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("the stream is still open")
			}
			if !strings.HasSuffix(w.String(), ": sign-in blocked\n\n") {
				t.Fatalf("body %q", w.String())
			}
			if r := serveOnce(h, openRequest(tok)); !isBlocked(r) {
				t.Fatalf("a stream that opens then: %d, want the 503 of the block", r.Code)
			}
		})
	}
}

func TestSignInRoutes_BlockedCanBeLifted(t *testing.T) {
	f := newFakeSignIn(t, "blocked")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
	move := clockOf(c)
	h := signInRouter(authWith(c))
	tok := mintFor(t, "alice", time.Hour)
	if w := getRoute(h, "/events", tok); !isBlocked(w) {
		t.Fatalf("status %d", w.Code)
	}
	f.set("clear")
	move(2100 * time.Millisecond)
	if w := getRoute(h, "/events", tok); w.Code != http.StatusOK {
		t.Fatalf("2.1 s later, with \"current\": %d, want 200", w.Code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	w, done := serveStream(h, openRequest(tok).WithContext(ctx))
	waitFor(t, "a stream to open again", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	if strings.Contains(w.String(), "blocked") {
		t.Fatalf("the stream was ended by the block that had been lifted: %q", w.String())
	}
}

// deniedPhrases are the words by which a reader of a 503's text takes it for a refusal.
var deniedPhrases = []string{"forbidden", "unauthorized", "not allowed", "permission denied"}

// jwksThatSays is a key source whose address answers with the given status.
func jwksThatSays(t *testing.T, status int) jwtutil.KeySource {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	t.Cleanup(srv.Close)
	return jwtutil.NewJWKSKeySource(srv.URL)
}

// Every 503 of every route: none of the phrases, whatever the key address or the sign-in check says, and
// readable for a page of another origin, Retry-After included.
func TestSignInRoutes_No503ReadsLikeARefusal(t *testing.T) {
	young := time.Now().Add(-time.Second)
	check := func(mode string) func(*testing.T) authConfig {
		return func(t *testing.T) authConfig {
			return authWith(testSignInChecker(t, newFakeSignIn(t, mode), time.Minute, time.Minute, 300*time.Millisecond, 8))
		}
	}
	keys := func(status int) func(*testing.T) authConfig {
		return func(t *testing.T) authConfig {
			a := testAuthConfig()
			a.keys = jwksThatSays(t, status)
			return a
		}
	}
	for name, c := range map[string]struct {
		auth  func(*testing.T) authConfig
		retry string
		paths []string
	}{
		"nobody answers":      {check("500"), "5", nil},
		"the check says 403":  {check("nosecret403"), "5", nil},
		"unknown":             {check("signinunknown"), "5", nil},
		"a new token":         {check("nosecret"), "5", nil},
		"blocked":             {check("blocked"), "5", nil},
		"the keys: 403":       {keys(http.StatusForbidden), "", nil},
		"the keys: 401":       {keys(http.StatusUnauthorized), "", nil},
		"the keys: 500":       {keys(http.StatusInternalServerError), "", nil},
		"audit without scope": {func(*testing.T) authConfig { return testAuthConfig() }, "", []string{"/audit"}},
	} {
		paths := c.paths
		if paths == nil {
			paths = []string{"/events", "/audit", "/openapi.json", "/notifications", "/notifications/x"}
		}
		for _, path := range paths {
			w := getRoute(signInRouter(c.auth(t)), path, tokenIssued(t, &young))
			body := strings.ToLower(w.Body.String())
			if w.Code != http.StatusServiceUnavailable || body == "" || w.Header().Get("Retry-After") != c.retry {
				t.Errorf("%s %s: %d, Retry-After %q, %q; want 503 and %q", name, path, w.Code, w.Header().Get("Retry-After"), body, c.retry)
			}
			for _, p := range deniedPhrases {
				if strings.Contains(body, p) {
					t.Errorf("%s %s: the 503 says %q: %s", name, path, p, body)
				}
			}
			if w.Header().Get("Access-Control-Allow-Origin") != "*" || !exposes(w, "Retry-After") {
				t.Errorf("%s %s: origin %q, exposed %q", name, path, w.Header().Get("Access-Control-Allow-Origin"), w.Header().Values("Access-Control-Expose-Headers"))
			}
		}
	}
}

// In a full table an answer that keeps a token out finds a place, "counts" gives way, and the answer to an
// older question changes nothing.
func TestSignInRoutes_AFullTableHasAPlaceForEveryNo(t *testing.T) {
	c := testSignInChecker(t, newFakeSignIn(t, "clear"), time.Minute, time.Minute, 2*time.Second, 8)
	c.maxMemos = 3
	move := clockOf(c)
	exp := time.Now().Add(time.Hour)
	t0 := c.now()
	put := func(name string, at time.Time, a signInAnswer) signInAnswer {
		e := c.acquire(name, exp)
		defer c.release(e)
		return recordAt(c, e, at, a)
	}
	kindOf := func(name string) signInKind {
		c.mu.Lock()
		defer c.mu.Unlock()
		if m := c.memos[signInKey(name)]; m != nil {
			return m.ans.kind
		}
		return signInUnknown
	}
	size := func() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.memos) }
	counts := signInAnswer{kind: signInClear}
	nos := map[string]signInAnswer{
		"no secret": {kind: signInNoSecret, cause: signInNoSecretCause},
		"blocked":   {kind: signInBlocked, cause: signInBlockedCause},
		"refused":   {kind: signInRefused, cause: "TokenInvalid"},
		"blocked 2": {kind: signInBlocked, cause: signInBlockedCause},
	}
	hold := func(when string) {
		t.Helper()
		for name, a := range nos {
			if got := kindOf(name); got != a.kind {
				t.Fatalf("%s: %q is remembered as %v, want %v", when, name, got, a.kind)
			}
		}
	}
	for i := 0; i < 3; i++ {
		put("counts "+strconv.Itoa(i), t0, counts)
	}
	n := 0
	for name, a := range nos {
		put(name, t0, a)
		if n++; n <= 3 && size() != 3 {
			t.Fatalf("%d answers after %d of them, want 3: \"counts\" gives way", size(), n)
		}
	}
	hold("a table full of \"counts\"")
	if size() != 4 {
		t.Fatalf("%d answers, want the 4 that keep a token out", size())
	}
	put("counts late", t0.Add(time.Second), counts)
	if kindOf("counts late") != signInUnknown {
		t.Fatal("\"counts\" got a place in a table full of the others")
	}
	hold("after a new \"counts\"")
	for name, a := range nos {
		if got := put(name, t0.Add(-time.Second), counts); got.kind != a.kind {
			t.Fatalf("%q: the \"counts\" of an older question is used", name)
		}
	}
	hold("after an older \"counts\"")
	// a stream that opens just then is told at once
	e := c.acquire("blocked", exp)
	sub := c.subscribe(e)
	select {
	case why := <-sub.ch:
		if why != "sign-in blocked" {
			t.Fatalf("told %q", why)
		}
	default:
		t.Fatal("a stream that opens is not told of the block")
	}
	c.unsubscribe(e, sub)
	c.release(e)
	// later, when nobody can use them any more, they give way too
	move(8 * time.Second)
	put("counts later", c.now(), counts)
	if kindOf("counts later") != signInClear || size() > 3 {
		t.Fatalf("8 s later: %v, %d answers; want a place and at most 3", kindOf("counts later"), size())
	}
}

// An answer that keeps a token out and can pass is used again for its whole time also in a full table that is
// looked through in between, and has gone after it.
func TestSignInRoutes_ANoIsSharedInAFullTableUntilItsTime(t *testing.T) {
	for _, mode := range []string{"cause=TokenInvalid", "blocked", "nosecret"} {
		f := newFakeSignIn(t, mode)
		c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
		c.maxMemos = 1
		move := clockOf(c)
		h := signInRouter(authWith(c))
		tok := mintFor(t, "alice", time.Hour)
		first := getRoute(h, "/events", tok)
		if first.Code == http.StatusOK || f.requests.Load() != 1 {
			t.Fatalf("%s: status %d after %d questions", mode, first.Code, f.requests.Load())
		}
		f.set("clear")
		sweep := func(name string) { // another person's request looks through the full table
			t.Helper()
			before := c.lastSweep
			if w := getRoute(h, "/events", mintFor(t, name, time.Hour)); w.Code != http.StatusOK {
				t.Fatalf("%s: %s gets %d", mode, name, w.Code)
			}
			if !c.lastSweep.After(before) {
				t.Fatalf("%s: the table was not looked through: the test tests nothing", mode)
			}
		}
		again := func(when string) {
			t.Helper()
			asked := f.requests.Load()
			if w := getRoute(h, "/events", tok); w.Code != first.Code || w.Body.String() != first.Body.String() || f.requests.Load() != asked {
				t.Fatalf("%s, %s: status %d, %d new questions; want %d and none", mode, when, w.Code, f.requests.Load()-asked, first.Code)
			}
		}
		move(1100 * time.Millisecond)
		sweep("bob")
		again("after 1.1 s")
		move(2700 * time.Millisecond)
		sweep("carol")
		if mode == "cause=TokenInvalid" { // the other two are used again for 2 s
			again("after 3.8 s")
		}
		move(3 * time.Second)
		sweep("dave")
		if c.memos[signInKey(tok)] != nil {
			t.Fatalf("%s: still in the table after its time", mode)
		}
	}
}

// holdingRecorder holds the write of the first event until gate is closed.
type holdingRecorder struct {
	*streamRecorder
	held, gate chan struct{}
}

func (h *holdingRecorder) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("event: "+globalTopic)) && bytes.Contains(p, []byte("the-first")) {
		close(h.held)
		<-h.gate
	}
	return h.streamRecorder.Write(p)
}

// What waits in the stream's queue when the stream is told to end is not written. Ten times, because
// select picks at random.
func TestSignInRoutes_NoQueuedEventGoesOutAfterTheEnd(t *testing.T) {
	for i := 0; i < 10; i++ {
		f := newFakeSignIn(t, "clear")
		c := testSignInChecker(t, f, time.Hour, 2*time.Hour, 2*time.Second, 8)
		move := clockOf(c)
		hb := newHub()
		h := newRouter(config{}, authWith(c), hb, &http.Client{Transport: emptyJSONTransport{}}, nil, nil)
		tok := mintFor(t, "alice", time.Hour)
		ctx, cancel := context.WithCancel(context.Background())
		w := &holdingRecorder{streamRecorder: newStreamRecorder(), held: make(chan struct{}), gate: make(chan struct{})}
		done := make(chan struct{})
		go func() { defer close(done); h.ServeHTTP(w, openRequest(tok).WithContext(ctx)) }()
		waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") && hb.count() == 1 })
		hb.broadcast(sseMessage{topic: globalTopic, data: []byte("the-first")})
		select {
		case <-w.held:
		case <-time.After(2 * time.Second):
			t.Fatal("the first event was not written")
		}
		for n := 0; n < 50; n++ {
			hb.broadcast(sseMessage{topic: globalTopic, data: []byte("queued")})
		}
		f.endedTok.Store(tok, true)
		move(6 * time.Second)
		if r := getRoute(h, "/events", tok); r.Code != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", r.Code)
		}
		close(w.gate)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("the stream is still open")
		}
		cancel()
		if s := w.String(); !strings.Contains(s, "the-first") || strings.Contains(s, "queued") || !strings.HasSuffix(s, ": sign-in ended\n\n") {
			t.Fatalf("round %d: %q, want the first event, the end and nothing else", i, s)
		}
	}
}

// logTo sends the log to the returned buffer for the rest of the test.
func logTo(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestSignInRoutes_ACallerThatLeavesIsNotARequestWithoutAnAnswer(t *testing.T) {
	const line = "the sign-in check gave no clear answer"
	for _, path := range []string{"/events", "/audit", "/openapi.json", "/notifications"} {
		buf := logTo(t)
		f := newFakeSignIn(t, "hang")
		h := signInRouter(authWith(testSignInChecker(t, f, time.Minute, time.Minute, 300*time.Millisecond, 8)))
		tok := mintFor(t, "alice", time.Hour)
		ctx, cancel := context.WithCancel(context.Background())
		r := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+tok)
		time.AfterFunc(50*time.Millisecond, cancel)
		if w := serveOnce(h, r); w.Code != statusClientClosedRequest || w.Header().Get("Retry-After") != "" {
			t.Fatalf("%s, the caller left: %d, want 499", path, w.Code)
		}
		if strings.Contains(buf.String(), line) {
			t.Fatalf("%s: a caller that left is logged as a request without an answer: %q", path, buf.String())
		}
		if w := getRoute(h, path, tok); !noSignInAnswer(w) || strings.Count(buf.String(), line) != 1 {
			t.Fatalf("%s, a caller that stays: %d, want 503 and one line: %q", path, w.Code, buf.String())
		}
	}
}

func TestSignInRoutes_TheLineForARefusedTokenComesOnceAMinutePerCause(t *testing.T) {
	const line = "refused: the sign-in check refused the token"
	buf := logTo(t)
	f := newFakeSignIn(t, "blocked")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
	move := clockOf(c)
	h := signInRouter(authWith(c))
	gone, blocked := mintFor(t, "gone", time.Hour), mintFor(t, "blocked", time.Hour)
	f.endedTok.Store(gone, true)
	for i := 0; i < 3; i++ {
		getRoute(h, "/events", gone)
		getRoute(h, "/events", blocked)
	}
	out := buf.String()
	if strings.Count(out, line) != 2 || strings.Count(out, "cause=SessionEnded") != 1 || strings.Count(out, "cause="+signInBlockedCause) != 1 {
		t.Fatalf("want one line for each of the two causes: %q", out)
	}
	move(61 * time.Second)
	getRoute(h, "/events", gone)
	if out := buf.String(); strings.Count(out, line) != 3 || !strings.Contains(out, "suppressed_since_last_log=2") {
		t.Fatalf("a minute later: want one more line, with the two held back: %q", out)
	}
	if strings.Contains(buf.String(), gone) || strings.Contains(buf.String(), blocked) {
		t.Fatal("the log holds a token")
	}
}

// Every answer as the other end sends it, with what each route makes of it.
func TestSignInRoutes_TheRecordedAnswers(t *testing.T) {
	want := map[string]string{
		"stands":                              "counts",
		"stands, a token for another service": "counts",
		"ended":                               "passed on",
		"no Secret":                           "passed on", // the token is old enough
		"nobody can tell":                     "unknown",
		"blocked":                             "blocked",
		"the server of the keys refuses":      "unknown",
		"the server of the keys is gone":      "unknown",
		"stands, without the header":          "unknown", // never the 400 itself
		"stands, a token for another service, without the header": "unknown",
	}
	for name := range signInAnswers {
		if want[name] == "" {
			t.Errorf("%q has no expected result", name)
		}
	}
	if len(signInAnswers) != 8 {
		t.Fatalf("%d answers, want 8", len(signInAnswers))
	}
	old := time.Now().Add(-time.Minute)
	for name, w := range want {
		t.Run(name, func(t *testing.T) {
			for _, path := range []string{"/events", "/audit", "/openapi.json", "/notifications", "/notifications/x"} {
				f := newFakeSignIn(t, "recorded="+name)
				h := signInRouter(authWith(testSignInChecker(t, f, time.Minute, time.Minute, 300*time.Millisecond, 8)))
				tok := tokenIssued(t, &old)
				ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
				r := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
				r.Header.Set("Authorization", "Bearer "+tok)
				got := serveOnce(h, r)
				cancel()
				body := got.Body.String()
				ok := false
				switch w {
				case "counts":
					ok = got.Code == http.StatusOK || path == "/audit" && body == auditScopingDisabledBody
				case "passed on":
					ok = got.Code == http.StatusUnauthorized && body == signInAnswers[name].Body && got.Header().Get("WWW-Authenticate") == signInAnswers[name].Headers.Get("WWW-Authenticate")
				case "blocked":
					ok = got.Code == http.StatusServiceUnavailable && body == signInAnswers[name].Body && got.Header().Get("Retry-After") == "5"
				case "unknown":
					ok = noSignInAnswer(got)
				}
				if !ok {
					t.Errorf("%s: %d %q, want %q", path, got.Code, body, w)
				}
			}
		})
	}
}

// Only the end of the sign-in is final; every other recorded answer gives way to a later "counts".
func TestSignInRoutes_OfTheRecordedAnswersOnlyTheEndIsFinal(t *testing.T) {
	old := time.Now().Add(-time.Minute)
	for name := range signInAnswers {
		f := newFakeSignIn(t, "recorded="+name)
		c := testSignInChecker(t, f, time.Minute, time.Minute, 300*time.Millisecond, 8)
		move := clockOf(c)
		h := signInRouter(authWith(c))
		tok := tokenIssued(t, &old)
		getRoute(h, "/events", tok)
		f.set("recorded=stands")
		move(6 * time.Second)
		want := http.StatusOK
		if name == "ended" {
			want = http.StatusUnauthorized
		}
		if w := getRoute(h, "/events", tok); w.Code != want {
			t.Errorf("%q, then \"stands\": %d, want %d", name, w.Code, want)
		}
	}
}

// The texts that are passed on to the caller hold none of the phrases. The field reason of every 401 is
// "Unauthorized", as in this proxy's own.
func TestSignInRoutes_ThePassedOnTextsDoNotReadLikeADenial(t *testing.T) {
	for _, name := range []string{"ended", "no Secret", "blocked"} {
		var st struct {
			Message string `json:"message"`
			Details struct {
				Causes []struct {
					Reason  string `json:"reason"`
					Message string `json:"message"`
				} `json:"causes"`
			} `json:"details"`
		}
		if err := json.Unmarshal([]byte(signInAnswers[name].Body), &st); err != nil || st.Message == "" || len(st.Details.Causes) != 1 {
			t.Fatalf("%q: %v, message %q, %d causes", name, err, st.Message, len(st.Details.Causes))
		}
		text := strings.ToLower(st.Message + "\n" + st.Details.Causes[0].Reason + "\n" + st.Details.Causes[0].Message)
		for _, p := range deniedPhrases {
			if strings.Contains(text, p) {
				t.Errorf("%q says %q: %s", name, p, text)
			}
		}
	}
}

// Nobody can tell, again and again: an open stream goes on, and one "counts" starts its time anew.
func TestSignInRoutes_NobodyCanTellForAWhileEndsNoStream(t *testing.T) {
	const cannotTell = "recorded=nobody can tell"
	f := newFakeSignIn(t, "recorded=stands")
	c := testSignInChecker(t, f, 100*time.Millisecond, defaultSignInCheckGiveUpAfter, time.Second, 8)
	move := clockOf(c)
	w, done, cancel := openStream(t, c, time.Hour)
	defer cancel()
	goesOn := func(when string) {
		t.Helper()
		n := f.requests.Load()
		waitFor(t, "three more questions "+when, 3*time.Second, func() bool { return f.requests.Load() >= n+3 })
		select {
		case <-done:
			t.Fatalf("the stream ended %s: %q", when, w.String())
		default:
		}
	}
	f.set(cannotTell)
	goesOn("at once")
	move(signInGrace - 2*time.Second)
	goesOn("28 s after the last \"counts\"")
	f.set("recorded=stands")
	goesOn("with \"counts\" again")
	f.set(cannotTell)
	goesOn("after it")
	move(50 * time.Second) // 78 s after the first "counts", 50 s after the last
	goesOn("50 s after the last \"counts\"")
	move(11 * time.Second)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the stream is open a minute after the last \"counts\"")
	}
	if !strings.HasSuffix(w.String(), ": sign-in check unavailable\n\n") {
		t.Fatalf("body %q", w.String())
	}
}

// The last character of a signature holds bits that nobody reads, so one token can be written in several
// valid ways. They are one token here: one question, one answer, one place.
func TestSignInRoutes_EverySpellingOfATokenIsTheSameToken(t *testing.T) {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	tok := mintFor(t, "alice", time.Hour)
	last := strings.IndexByte(letters, tok[len(tok)-1])
	plain := signInRouter(testAuthConfig())
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
	h := signInRouter(authWith(c))
	f.endedTok.Store(tok, true)
	if w := getRoute(h, "/events", tok); w.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", w.Code)
	}
	spellings := 0
	for i := 0; i < 16; i++ {
		s := tok[:len(tok)-1] + string(letters[last&^15|i])
		if w := getRoute(plain, "/events", s); w.Code != http.StatusOK {
			t.Fatalf("spelling %d is not valid (%d): the test tests nothing", i, w.Code)
		}
		if s != tok {
			spellings++
		}
		for _, path := range []string{"/events", "/audit", "/notifications"} {
			if w := getRoute(h, path, s); w.Code != http.StatusUnauthorized || w.Body.String() != sessionEndedBody(t) {
				t.Fatalf("%s, spelling %d of an ended token: %d, want the 401", path, i, w.Code)
			}
		}
	}
	c.mu.Lock()
	n := len(c.memos)
	c.mu.Unlock()
	if spellings != 15 || n != 1 || f.requests.Load() != 1 {
		t.Fatalf("%d other spellings, %d answers remembered, %d questions; want 15, 1 and 1", spellings, n, f.requests.Load())
	}
	if signInKey("a.b.cccc") == signInKey("a.d.cccc") || signInKey("a.b.cccc") == signInKey("d.b.cccc") || signInKey("a.b.cccc") == signInKey("a.b.dddd") {
		t.Fatal("another header, payload or signature must be another token")
	}
}

// The table has a hard limit for the answers that keep a token out as well. Beyond it such a token is still
// refused, by a question each time.
func TestSignInRoutes_TheTableHasAHardLimit(t *testing.T) {
	buf := logTo(t)
	const line = "no place to remember an answer"
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
	if c.maxMemos != 10000 || c.maxNos != 20000 {
		t.Fatalf("the limits are %d and %d", c.maxMemos, c.maxNos)
	}
	c.maxMemos, c.maxNos = 2, 4
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { _ = provider.Shutdown(context.Background()) }()
	var err error
	if c.notStored, err = provider.Meter("test").Int64Counter("not_stored"); err != nil {
		t.Fatal(err)
	}
	move := clockOf(c)
	h := signInRouter(authWith(c))
	var toks []string
	for i := 0; i < 7; i++ {
		tok := mintFor(t, "ended"+strconv.Itoa(i), time.Hour)
		f.endedTok.Store(tok, true)
		toks = append(toks, tok)
		if i == 4 && strings.Contains(buf.String(), line) {
			t.Fatal("the warning came before the limit")
		}
		if w := getRoute(h, "/events", tok); w.Code != http.StatusUnauthorized {
			t.Fatalf("token %d: %d, want 401", i, w.Code)
		}
	}
	c.mu.Lock()
	n := len(c.memos)
	c.mu.Unlock()
	if n != 4 {
		t.Fatalf("%d answers are remembered, want 4", n)
	}
	if strings.Count(buf.String(), line) != 1 {
		t.Fatalf("want one warning in a minute: %q", buf.String())
	}
	for i, tok := range toks {
		before, want := f.requests.Load(), int64(0)
		if i >= 4 {
			want = 1
		}
		if w := getRoute(h, "/events", tok); w.Code != http.StatusUnauthorized || f.requests.Load()-before != want {
			t.Fatalf("token %d again: %d after %d questions, want 401 after %d", i, w.Code, f.requests.Load()-before, want)
		}
	}
	if w := getRoute(h, "/events", mintFor(t, "bob", time.Hour)); w.Code != http.StatusOK {
		t.Fatalf("a token that counts, with a full table: %d, want 200", w.Code)
	}
	move(61 * time.Second)
	getRoute(h, "/events", toks[6])
	if out := buf.String(); strings.Count(out, line) != 2 || !strings.Contains(out, "remembered=4 suppressed_since_last_log=6") {
		t.Fatalf("a minute later: want a second warning, with the 6 held back: %q", out)
	}
	var got metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &got); err != nil || len(got.ScopeMetrics) != 1 {
		t.Fatalf("%v, %d", err, len(got.ScopeMetrics))
	}
	sum, ok := got.ScopeMetrics[0].Metrics[0].Data.(metricdata.Sum[int64])
	if !ok || len(sum.DataPoints) != 1 || sum.DataPoints[0].Value != 8 { // the 2 warnings and the 6 held back
		t.Fatalf("answers without a place: %+v, want 8", got.ScopeMetrics[0].Metrics[0].Data)
	}
}

// recordAt records an answer to a question about e's token that began at the given time.
func recordAt(c *signInChecker, e *signInEntry, at time.Time, a signInAnswer) signInAnswer {
	return c.record(e, &signInQuestion{started: at}, a)
}

// An answer that keeps a token out finds no place in the full table. A question about the same token that
// began before it and is still running cannot let the person in, neither at once nor later.
func TestSignInRoutes_AnOlderQuestionBringsNothingBackWhenTheTableIsFull(t *testing.T) {
	nos := map[string]signInAnswer{
		"blocked":   {kind: signInBlocked, cause: signInBlockedCause},
		"no secret": {kind: signInNoSecret, cause: signInNoSecretCause},
		"ended":     {kind: signInRefused, cause: signInFinalCause},
	}
	for name, no := range nos {
		c := testSignInChecker(t, newFakeSignIn(t, "clear"), time.Hour, 2*time.Hour, 2*time.Second, 8)
		c.maxMemos, c.maxNos = 2, 2
		exp := time.Now().Add(time.Hour)
		for _, other := range []string{"x", "y"} {
			e := c.acquire(other, exp)
			recordAt(c, e, c.now(), signInAnswer{kind: signInRefused, cause: signInFinalCause})
			c.release(e)
		}
		e := c.acquire("a person", exp)
		older := c.begin(e.key)
		newer := c.begin(e.key)
		if got := c.record(e, newer, no); got.kind != no.kind {
			t.Fatalf("%s: the request that asked gets %v", name, got.kind)
		}
		c.mu.Lock()
		if len(c.memos) != 2 || c.memos[e.key] != nil {
			t.Fatalf("%s found a place: the test tests nothing", name)
		}
		c.memos = map[[32]byte]*signInMemo{} // there is room again
		c.mu.Unlock()
		if name != "no secret" { // that one ends a stream only the second time
			sub := c.subscribe(e)
			select {
			case <-sub.ch:
			default:
				t.Fatalf("%s: a stream that opens then is not told", name)
			}
			c.unsubscribe(e, sub)
		}
		if got := c.record(e, older, signInAnswer{kind: signInClear}); got.kind != no.kind {
			t.Fatalf("%s: the older question lets the person in", name)
		}
		if a, ok := c.remembered(e.key); ok && a.kind == signInClear {
			t.Fatalf("%s: the \"counts\" of the older question is remembered", name)
		}
		if got := c.record(e, c.begin(e.key), signInAnswer{kind: signInClear}); got.kind != signInClear {
			t.Fatalf("%s: a question that began after it is not believed", name)
		}
		sub := c.subscribe(e)
		if len(sub.ch) != 0 {
			t.Fatalf("%s: a stream is told of an answer that a later one has replaced", name)
		}
		c.unsubscribe(e, sub)
		c.release(e)
		if len(c.running) != 0 {
			t.Fatalf("%s: %d tokens still have a running question", name, len(c.running))
		}
	}
}

// The open streams of a person are told at once also when the answer finds no place.
func TestSignInRoutes_AFullTableStillEndsTheOpenStreams(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Hour, 2*time.Hour, 2*time.Second, 8)
	c.maxMemos, c.maxNos = 1, 1
	move := clockOf(c)
	h := signInRouter(authWith(c))
	other, tok := mintFor(t, "other", time.Hour), mintFor(t, "alice", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, done := serveStream(h, openRequest(tok).WithContext(ctx))
	waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	f.endedTok.Store(other, true)
	getRoute(h, "/events", other) // takes the only place
	f.set("blocked")
	move(6 * time.Second)
	if r := getRoute(h, "/events", tok); !isBlocked(r) {
		t.Fatalf("status %d", r.Code)
	}
	if _, ok := c.remembered(signInKey(tok)); ok {
		t.Fatal("the answer found a place: the test tests nothing")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the stream is still open")
	}
	if !strings.HasSuffix(w.String(), ": sign-in blocked\n\n") {
		t.Fatalf("body %q", w.String())
	}
}

// With the real limits: three times as many ended tokens as there are places. The table stays at its limit
// and inside the memory it is calculated for.
func TestSignInRoutes_AFullTableDoesNotGrow(t *testing.T) {
	c := testSignInChecker(t, newFakeSignIn(t, "clear"), time.Minute, time.Minute, 2*time.Second, 8)
	exp := time.Now().Add(time.Hour)
	ended := signInAnswers["ended"].Body
	heap := func() uint64 {
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return ms.HeapAlloc
	}
	before := heap()
	for i := 0; i < 3*signInMaxNos; i++ {
		e := &signInEntry{key: signInKey("token " + strconv.Itoa(i)), exp: exp}
		if a := recordAt(c, e, c.now(), signInAnswer{kind: signInRefused, cause: signInFinalCause, body: []byte(ended)}); !a.final() {
			t.Fatalf("token %d: %v", i, a.kind)
		}
	}
	after := heap()
	if len(c.memos) != signInMaxNos {
		t.Fatalf("%d answers, want %d", len(c.memos), signInMaxNos)
	}
	used := int64(after) - int64(before)
	t.Logf("%d answers take %d KB", len(c.memos), used>>10)
	if used > 20<<20 {
		t.Fatalf("%d answers take %d KB, want at most 20 MB", len(c.memos), used>>10)
	}
	runtime.KeepAlive(c)
}

// An older answer that can pass, to a question that was still running, does not replace a newer one that keeps
// the token out and found no place: a stream that is just opening is told at once, and why. An end does.
func TestSignInRoutes_AnOlderNoDoesNotDelayTheEndOfAnOpeningStream(t *testing.T) {
	noSecret := signInAnswer{kind: signInNoSecret, cause: signInNoSecretCause}
	blocked := signInAnswer{kind: signInBlocked, cause: signInBlockedCause}
	refused := signInAnswer{kind: signInRefused, cause: "TokenInvalid"}
	ended := signInAnswer{kind: signInRefused, cause: signInFinalCause}
	for name, x := range map[string]struct {
		newer, older, holds signInAnswer
		told                string
	}{
		"no secret after blocked": {blocked, noSecret, blocked, "sign-in blocked"},
		"no secret after refused": {refused, noSecret, refused, "sign-in ended"},
		"no secret after ended":   {ended, noSecret, ended, "sign-in ended"},
		"blocked after ended":     {ended, blocked, ended, "sign-in ended"},
		"ended after blocked":     {blocked, ended, ended, "sign-in ended"},
	} {
		c := testSignInChecker(t, newFakeSignIn(t, "clear"), time.Hour, 2*time.Hour, 2*time.Second, 8)
		c.maxMemos, c.maxNos = 2, 2
		exp := time.Now().Add(time.Hour)
		for _, other := range []string{"x", "y"} {
			e := c.acquire(other, exp)
			recordAt(c, e, c.now(), ended)
			c.release(e)
		}
		e := c.acquire("a person", exp)
		older := c.begin(e.key)
		newer := c.begin(e.key)
		c.record(e, newer, x.newer)
		if got := c.record(e, older, x.older); got.kind != x.holds.kind || got.cause != x.holds.cause {
			t.Fatalf("%s: %v %q holds, want %q", name, got.kind, got.cause, x.holds.cause)
		}
		if c.memos[e.key] != nil {
			t.Fatalf("%s: an answer found a place: the test tests nothing", name)
		}
		sub := c.subscribe(e)
		select {
		case why := <-sub.ch:
			if why != x.told {
				t.Fatalf("%s: told %q, want %q", name, why, x.told)
			}
		default:
			t.Fatalf("%s: a stream that opens is not told", name)
		}
		c.unsubscribe(e, sub)
		c.release(e)
	}
}

// A long answer goes in full to the request that asked. It is remembered with a short body, and everything else
// about it stays: the status, the cause, the headers, and that an end is final.
func TestSignInRoutes_ALongAnswerIsPassedOnInFullAndRememberedShort(t *testing.T) {
	old := time.Now().Add(-time.Minute)
	type status struct {
		Code    int
		Details struct{ Causes []struct{ Reason string } }
	}
	for cause, code := range map[string]int{signInFinalCause: 401, "TokenInvalid": 401, signInNoSecretCause: 401, signInBlockedCause: 503} {
		for _, size := range []int{signInKeepBody, signInKeepBody + 1, signInMaxBody} {
			what := cause + ", " + strconv.Itoa(size) + " bytes"
			f := newFakeSignIn(t, "long="+strconv.Itoa(size)+","+cause)
			c := testSignInChecker(t, f, time.Minute, time.Minute, 2*time.Second, 8)
			move := clockOf(c)
			h := signInRouter(authWith(c))
			tok := tokenIssued(t, &old)
			first := getRoute(h, "/events", tok)
			if first.Code != code || first.Body.Len() != size {
				t.Fatalf("%s: the request that asked gets %d with %d bytes", what, first.Code, first.Body.Len())
			}
			again := getRoute(h, "/events", tok)
			if n := f.requests.Load(); n != 1 {
				t.Fatalf("%s: %d questions, want 1: the answer is not remembered", what, n)
			}
			if again.Code != code {
				t.Fatalf("%s: used again it is a %d", what, again.Code)
			}
			for _, k := range []string{"WWW-Authenticate", "Retry-After", "Content-Type"} {
				if again.Header().Get(k) != first.Header().Get(k) {
					t.Fatalf("%s: used again, %s is %q, want %q", what, k, again.Header().Get(k), first.Header().Get(k))
				}
			}
			if same := again.Body.String() == first.Body.String(); same != (size <= signInKeepBody) || again.Body.Len() > signInKeepBody {
				t.Fatalf("%s: used again it has %d bytes, the same: %v", what, again.Body.Len(), same)
			}
			var st status
			if err := json.Unmarshal(again.Body.Bytes(), &st); err != nil || st.Code != code || len(st.Details.Causes) != 1 || st.Details.Causes[0].Reason != cause {
				t.Fatalf("%s: used again its body is %q (%v)", what, again.Body.String(), err)
			}
			if cause == signInFinalCause { // and it stays final
				f.set("clear")
				move(10 * time.Minute)
				if w := getRoute(h, "/events", tok); w.Code != code || f.requests.Load() != 1 {
					t.Fatalf("%s: 10 minutes later %d after %d questions", what, w.Code, f.requests.Load())
				}
			}
		}
	}
	for name, a := range signInAnswers {
		if len(a.Body) > signInKeepBody {
			t.Errorf("%q has %d bytes: used again it would not be passed on byte for byte", name, len(a.Body))
		}
	}
}

// The limit in bytes, with the real number of answers: the longest body that is remembered, and the longest
// that is read.
func TestSignInRoutes_AFullTableOfLongAnswersStaysSmall(t *testing.T) {
	heap := func() int64 {
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return int64(ms.HeapAlloc)
	}
	for _, size := range []int{signInKeepBody, signInMaxBody} {
		c := testSignInChecker(t, newFakeSignIn(t, "clear"), time.Minute, time.Minute, 2*time.Second, 8)
		exp := time.Now().Add(time.Hour)
		before := heap()
		for i := 0; i < signInMaxNos; i++ {
			e := &signInEntry{key: signInKey("token " + strconv.Itoa(i)), exp: exp}
			a := signInAnswer{kind: signInRefused, cause: signInFinalCause, body: bytes.Repeat([]byte("x"), size)}
			if got := recordAt(c, e, c.now(), a); !got.final() || len(got.body) != size {
				t.Fatalf("token %d: %v with %d bytes", i, got.kind, len(got.body))
			}
		}
		used := heap() - before
		if len(c.memos) != signInMaxNos {
			t.Fatalf("%d answers, want %d", len(c.memos), signInMaxNos)
		}
		t.Logf("%d answers of %d bytes take %d KB", len(c.memos), size, used>>10)
		if used > 20<<20 {
			t.Fatalf("%d answers of %d bytes take %d KB, want at most 20 MB", len(c.memos), size, used>>10)
		}
		runtime.KeepAlive(c)
	}
}

// In a table full of answers that can pass, an end that is final still gets a place.
func TestSignInRoutes_AnEndTakesThePlaceOfAnAnswerThatCanPass(t *testing.T) {
	c := testSignInChecker(t, newFakeSignIn(t, "clear"), time.Minute, time.Minute, 2*time.Second, 8)
	c.maxMemos, c.maxNos = 2, 3
	exp := time.Now().Add(time.Hour)
	put := func(name string, a signInAnswer) *signInEntry {
		e := c.acquire(name, exp)
		defer c.release(e)
		recordAt(c, e, c.now(), a)
		return e
	}
	for i := 0; i < 5; i++ {
		put("blocked "+strconv.Itoa(i), signInAnswer{kind: signInBlocked, cause: signInBlockedCause})
	}
	for i := 0; i < 4; i++ {
		e := put("ended "+strconv.Itoa(i), signInAnswer{kind: signInRefused, cause: signInFinalCause})
		if a, _ := c.remembered(e.key); a.final() != (i < 3) || len(c.memos) != 3 {
			t.Fatalf("end %d: remembered %v, %d answers; want the first three, and 3", i, a.final(), len(c.memos))
		}
	}
}
