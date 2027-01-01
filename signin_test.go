package main

// The optional sign-in check (signin.go), against a fake server that answers as the documented
// answers say. Nothing here knows who answers in a real cluster.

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
)

const signInMissingSub = `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"missing 'sub' query parameter","reason":"BadRequest","code":400}` + "\n"

const signInExpiredBody = `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"the bearer token has expired","reason":"Unauthorized","code":401,"details":{"causes":[{"reason":"TokenExpired","message":"the bearer token has expired; log in again"}]}}` + "\n"

// signInAnswers are the answers of the other end as it sends them (testdata/sign_in_answers.json), by case.
var signInAnswers = func() map[string]recordedAnswer {
	b, err := os.ReadFile("testdata/sign_in_answers.json")
	if err != nil {
		panic(err)
	}
	var all []recordedAnswer
	if err := json.Unmarshal(b, &all); err != nil {
		panic(err)
	}
	m := map[string]recordedAnswer{}
	for _, a := range all {
		m[a.Case] = a
	}
	return m
}()

type recordedAnswer struct {
	Case    string      `json:"case"`
	Status  int         `json:"status"`
	Headers http.Header `json:"headers"`
	Body    string      `json:"body"`
}

var (
	signInNoSecretBody = signInAnswers["no Secret"].Body
	signInBlockedBody  = signInAnswers["blocked"].Body
)

// fakeSignIn answers the question the way its mode says; the mode can change while a test runs.
type fakeSignIn struct {
	srv       *httptest.Server
	mode      atomic.Value // string
	requests  atomic.Int64
	inflight  atomic.Int64
	maxSeen   atomic.Int64
	opened    atomic.Int64 // event-stream answers begun
	streamed  atomic.Int64 // event-stream answers whose connection the asker closed
	delay     atomic.Int64 // ns each answer waits
	failFirst atomic.Int64 // this many answers, from now, are a 500 whatever the mode
	endedTok  sync.Map     // tokens whose sign-in was ended: they get the ended answer whatever the mode

	mu     sync.Mutex
	auths  []string
	agents []string
	paths  []string
	meths  []string
	other  *httptest.Server // redirect target
}

func newFakeSignIn(t *testing.T, mode string) *fakeSignIn {
	t.Helper()
	f := &fakeSignIn{}
	f.mode.Store(mode)
	f.other = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1000000) // a request that reaches the redirect target is a failure
	}))
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(func() { f.srv.Close(); f.other.Close() })
	return f
}

func (f *fakeSignIn) serve(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	n := f.inflight.Add(1)
	defer f.inflight.Add(-1)
	for {
		m := f.maxSeen.Load()
		if n <= m || f.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	f.mu.Lock()
	f.auths = append(f.auths, r.Header.Get("Authorization"))
	f.agents = append(f.agents, r.Header.Get("User-Agent"))
	f.paths = append(f.paths, r.URL.RequestURI())
	f.meths = append(f.meths, r.Method)
	f.mu.Unlock()
	if d := time.Duration(f.delay.Load()); d > 0 {
		select {
		case <-time.After(d):
		case <-r.Context().Done():
			return
		}
	}
	mode := f.mode.Load().(string)
	if _, ended := f.endedTok.Load(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); ended {
		mode = "ended"
	}
	if f.failFirst.Load() > 0 {
		f.failFirst.Add(-1)
		mode = "500"
	}
	if cause, ok := strings.CutPrefix(mode, "cause="); ok { // a 401 with exactly this cause
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"kind":"Status","status":"Failure","code":401,"details":{"causes":[{"reason":` + strconv.Quote(cause) + `}]}}` + "\n"))
		return
	}
	if v, ok := strings.CutPrefix(mode, "long="); ok { // "long=<bytes>,<cause>": a body of exactly that length
		size, cause, _ := strings.Cut(v, ",")
		n, _ := strconv.Atoi(size)
		code := http.StatusUnauthorized
		if cause == "SignInBlocked" {
			code = http.StatusServiceUnavailable
		}
		head := `{"kind":"Status","status":"Failure","code":` + strconv.Itoa(code) + `,"details":{"causes":[{"reason":` + strconv.Quote(cause) + `}]},"message":"`
		w.Header().Set("WWW-Authenticate", `Bearer error="long_answer"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(head + strings.Repeat("x", n-len(head)-3) + "\"}\n"))
		return
	}
	if name, ok := strings.CutPrefix(mode, "recorded="); ok { // an answer of testdata/sign_in_answers.json
		name, bare := strings.CutSuffix(name, ", without the header")
		a, known := signInAnswers[name]
		if !known {
			panic("no such answer: " + name)
		}
		for k, v := range a.Headers {
			if !bare || k != "X-Snowplow-Sign-In" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(a.Status)
		_, _ = w.Write([]byte(a.Body))
		return
	}
	switch mode {
	case "nocause401":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"kind":"Status","status":"Failure","code":401,"details":{"causes":[]}}` + "\n"))
	case "clear": // the other end has looked, and the token counts
		w.Header().Set("X-Snowplow-Sign-In", "current")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(signInMissingSub))
	case "oldtext", "oldhdr", "wrongvalue", "twice": // the documented 400 without that proof
		switch mode {
		case "oldhdr":
			w.Header().Set("X-Snowplow-Refreshes-Cause", "SubscriptionMissing")
		case "wrongvalue":
			w.Header().Set("X-Snowplow-Sign-In", "currently")
		case "twice":
			w.Header().Add("X-Snowplow-Sign-In", "current")
			w.Header().Add("X-Snowplow-Sign-In", "current")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(signInMissingSub))
	case "named", "namedother", "namedtwo": // a 401 with the proof; only "named" has the one right cause
		causes := map[string]string{
			"named":      `{"reason":"TokenAudienceMismatch"}`,
			"namedother": `{"reason":"TokenMissing"}`,
			"namedtwo":   `{"reason":"TokenAudienceMismatch"},{"reason":"TokenMissing"}`,
		}[mode]
		w.Header().Set("X-Snowplow-Sign-In", "current")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"kind":"Status","status":"Failure","code":401,"details":{"causes":[` + causes + `]}}` + "\n"))
	case "nosecret", "nosecret403", "nosecrettwo", "nosecretother": // only the first is the agreed answer
		status, body := http.StatusUnauthorized, signInNoSecretBody
		switch mode {
		case "nosecret403":
			status = http.StatusForbidden
		case "nosecrettwo":
			body = strings.Replace(body, `"causes":[`, `"causes":[{"reason":"TokenMissing"},`, 1)
		case "nosecretother":
			body = strings.Replace(body, "SessionCredentialMissing", "SessioncredentialMissing", 1)
			w.Header().Set("X-Snowplow-Sign-In", "current")
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	case "blocked", "blocked403", "blockedtwo", "blockedother", "signinunknown": // only the first says "blocked"
		status, body := http.StatusServiceUnavailable, signInBlockedBody
		switch mode {
		case "blocked403":
			status = http.StatusForbidden
		case "blockedtwo":
			body = strings.Replace(body, `"causes":[`, `"causes":[{"reason":"TokenMissing"},`, 1)
		case "blockedother":
			body = strings.Replace(body, "SignInBlocked", "Signinblocked", 1)
		case "signinunknown":
			body = strings.Replace(body, "SignInBlocked", "SignInUnknown", 1)
		}
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	case "200current":
		w.Header().Set("X-Snowplow-Sign-In", "current")
		w.WriteHeader(http.StatusOK)
	case "503current":
		w.Header().Set("X-Snowplow-Sign-In", "current")
		w.WriteHeader(http.StatusServiceUnavailable)
	case "ended":
		body, _ := os.ReadFile("testdata/session_ended_401.json")
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write(body)
	case "expired":
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(signInExpiredBody))
	case "malformed401":
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("not json"))
	case "500":
		http.Error(w, "boom", http.StatusInternalServerError)
	case "404":
		http.NotFound(w, r)
	case "other400":
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"something else"}`))
	case "stream":
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		f.opened.Add(1)
		_, _ = w.Write([]byte(": keepalive\n\n"))
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			f.streamed.Add(1)
		case <-time.After(5 * time.Second):
		}
	case "hang":
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	case "redirect":
		http.Redirect(w, r, f.other.URL+"/elsewhere", http.StatusFound)
	}
}

func (f *fakeSignIn) set(mode string) { f.mode.Store(mode) }

func testSignInChecker(t *testing.T, f *fakeSignIn, interval, giveUp, timeout time.Duration, inflight int) *signInChecker {
	t.Helper()
	c, err := newSignInChecker(signInConfig{url: f.srv.URL, interval: interval, giveUpAfter: giveUp, timeout: timeout, maxInFlight: inflight}, nil)
	if err != nil {
		t.Fatalf("newSignInChecker: %v", err)
	}
	return c
}

// askOnce is a request's question at the start, with its hold on the entry given back.
func askOnce(c *signInChecker, tok string) signInAnswer {
	a, e := c.checkAtOpen(context.Background(), tok, time.Now().Add(time.Hour))
	if e != nil {
		c.release(e)
	}
	return a
}

func mintFor(t *testing.T, name string, dur time.Duration) string {
	t.Helper()
	tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{
		Username: name, Groups: []string{"devs"}, Duration: dur, KeyID: testKeyID, PrivateKey: testPrivateKey,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	return tok
}

func signInRouter(auth authConfig) http.Handler {
	return newRouter(config{}, auth, newHub(), &http.Client{Transport: emptyJSONTransport{}}, nil, nil)
}

func openRequest(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/notifications", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

// serveOnce runs one request to the end and returns the recorder.
func serveOnce(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func authWith(c *signInChecker) authConfig {
	a := testAuthConfig()
	a.signIn = c
	return a
}

// --- off = as today -------------------------------------------------------------------------

func TestSignIn_OffIsAsToday(t *testing.T) {
	f := newFakeSignIn(t, "ended")
	router := signInRouter(testAuthConfig()) // no checker: the fake is never configured
	ctx, cancel := context.WithCancel(context.Background())
	r := openRequest(mintFor(t, "alice", time.Hour)).WithContext(ctx)
	w, done := serveStream(router, r)
	waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done
	if n := f.requests.Load(); n != 0 {
		t.Fatalf("with no address configured %d questions were asked, want 0", n)
	}
	t.Setenv(envSignInCheckURL, "")
	if _, on, err := loadSignInConfig(); on || err != nil {
		t.Fatalf("an empty address must be off without an error: on=%v err=%v", on, err)
	}
}

// --- the question ---------------------------------------------------------------------------

func TestSignIn_TheQuestionIsExactlyTheDocumentedOne(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	tok := mintFor(t, "alice", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	w, done := serveStream(signInRouter(authWith(c)), openRequest(tok).WithContext(ctx))
	waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	cancel()
	<-done
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.auths) != 1 || f.auths[0] != "Bearer "+tok {
		t.Fatalf("the token must reach the configured address as a bearer token, once: %d questions", len(f.auths))
	}
	if f.agents[0] != "sse-proxy" || f.paths[0] != "/" || f.meths[0] != http.MethodGet {
		t.Fatalf("user agent %q, request URI %q, method %q: want sse-proxy, / (no query), GET", f.agents[0], f.paths[0], f.meths[0])
	}
}

func TestSignIn_ClearAnswerOpensTheStream(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	ctx, cancel := context.WithCancel(context.Background())
	w, done := serveStream(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour)).WithContext(ctx))
	waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	cancel()
	<-done
}

// signInRefusalHolds is what the refusal tests stand on, so the mutation test can run it with a wrong
// classifier and require it to fail.
func signInRefusalHolds(t *testing.T, mode, wantBody string) bool {
	t.Helper()
	f := newFakeSignIn(t, mode)
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour)))
	return w.Code == http.StatusUnauthorized && w.Body.String() == wantBody &&
		w.Header().Get("WWW-Authenticate") == `Bearer error="invalid_token"` && !strings.Contains(w.Body.String(), ": connected")
}

func TestSignIn_SessionEndedIsRefusedWithTheOtherEndsBodyByteForByte(t *testing.T) {
	want, err := os.ReadFile("testdata/session_ended_401.json")
	if err != nil {
		t.Fatal(err)
	}
	if !signInRefusalHolds(t, "ended", string(want)) {
		t.Fatal("a token that no longer counts was not refused with the other end's body, challenge and 401")
	}
}

func TestSignIn_AnyOtherCauseOfA401IsRelayedToo(t *testing.T) {
	if !signInRefusalHolds(t, "expired", signInExpiredBody) {
		t.Fatal("a 401 with another cause was not relayed byte for byte")
	}
}

// The mutation test: with the 401 read as unknown, the refusal check must go red.
func TestSignIn_MutationA401ReadAsUnknownTurnsTheRefusalTestRed(t *testing.T) {
	orig := signInClassify
	defer func() { signInClassify = orig }()
	signInClassify = func(c *signInChecker, status int, h http.Header, body []byte) signInAnswer {
		if status == http.StatusUnauthorized {
			return signInAnswer{kind: signInUnknown}
		}
		return orig(c, status, h, body)
	}
	want, _ := os.ReadFile("testdata/session_ended_401.json")
	if signInRefusalHolds(t, "ended", string(want)) {
		t.Fatal("the refusal test still passed with every 401 read as unknown: it does not test what it says")
	}
	// and the other way: a 400 about the parameter read as unknown must stop the stream from opening
	signInClassify = func(c *signInChecker, status int, h http.Header, body []byte) signInAnswer {
		if status == http.StatusBadRequest {
			return signInAnswer{kind: signInUnknown}
		}
		return orig(c, status, h, body)
	}
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	if w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour))); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("with the clear answer read as unknown the open must be a 503, got %d", w.Code)
	}
}

func TestSignIn_UnknownAtTheStartIs503AndNoStream(t *testing.T) {
	for _, mode := range []string{"500", "404", "other400", "oldtext", "oldhdr", "wrongvalue", "twice", "namedother", "namedtwo", "200current", "503current", "nosecret403", "nosecrettwo", "nosecretother", "blocked403", "blockedtwo", "blockedother", "signinunknown", "malformed401", "stream", "hang", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeSignIn(t, mode)
			c := testSignInChecker(t, f, time.Second, time.Minute, 300*time.Millisecond, 8)
			start := time.Now()
			w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour)))
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s: status %d, want 503", mode, w.Code)
			}
			if strings.Contains(w.Body.String(), ": connected") {
				t.Fatalf("%s: a stream was opened", mode)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatalf("%s: the answer took %s, the limit of one question is 300 ms", mode, time.Since(start))
			}
		})
	}
}

func TestSignIn_AnEventStreamAnswerIsClosedAtOnce(t *testing.T) {
	f := newFakeSignIn(t, "stream")
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour)))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", w.Code)
	}
	// The opening asks, then retries once: every event stream that was opened must have been closed by the asker.
	waitFor(t, "every opened event stream to be closed by the asker", 3*time.Second, func() bool {
		o := f.opened.Load()
		return o >= 1 && f.streamed.Load() == o
	})
	if o := f.opened.Load(); o < 1 || o > 2 {
		t.Fatalf("%d event streams were opened, want 1 or 2 (the question and its one retry)", o)
	}
}

// The counter above must be able to tell: a client that keeps the body open leaves it behind, and closing moves it.
func TestSignIn_MutationAnEventStreamLeftOpenIsSeenByTheCounter(t *testing.T) {
	f := newFakeSignIn(t, "stream")
	resp, err := http.Get(f.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the stream to be begun", 2*time.Second, func() bool { return f.opened.Load() == 1 })
	time.Sleep(300 * time.Millisecond)
	if f.streamed.Load() != 0 {
		t.Fatal("the counter moved while the body was held open: it does not measure closing")
	}
	resp.Body.Close()
	waitFor(t, "the closed stream to be counted", 2*time.Second, func() bool { return f.streamed.Load() == 1 })
}

func TestSignIn_ARedirectIsNotFollowedAndTheTokenGoesNowhereElse(t *testing.T) {
	f := newFakeSignIn(t, "redirect")
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour)))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", w.Code)
	}
	if n := f.requests.Load(); n < 1 || n > 2 {
		t.Fatalf("the redirect target was reached or the address was asked %d times (want 1 or 2, the second being the one retry at the start)", n)
	}
}

// --- sharing --------------------------------------------------------------------------------

func TestSignIn_RequestsOfOneTokenShareQuestions(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	f.delay.Store(int64(100 * time.Millisecond))
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	tok := mintFor(t, "alice", time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); askOnce(c, tok) }()
	}
	wg.Wait()
	// A request is never answered by a question that began before it arrived, so a burst can need a second
	// question; it never needs one per request.
	if n := f.requests.Load(); n < 1 || n > 2 {
		t.Fatalf("20 simultaneous opens of one token asked %d questions, want 1 or 2", n)
	}
}

func TestSignIn_TwoTokensOfOnePersonAreTwoQuestions(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	a, b := mintFor(t, "alice", time.Hour), mintFor(t, "alice", 2*time.Hour)
	askOnce(c, a)
	askOnce(c, b)
	if n := f.requests.Load(); n != 2 {
		t.Fatalf("two tokens asked %d questions, want 2", n)
	}
}

func TestSignIn_TheShareKeyIsAHashOfTheTokenAndTheEntryGoesWithTheRequest(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	tok := mintFor(t, "alice-the-person", time.Hour)
	_, e := c.checkAtOpen(context.Background(), tok, time.Now().Add(time.Hour))
	if e == nil {
		t.Fatal("a clear answer must hand back the held entry")
	}
	c.mu.Lock()
	if len(c.entries) != 1 {
		t.Fatalf("%d entries, want 1", len(c.entries))
	}
	for k := range c.entries {
		if k != signInKey(tok) {
			t.Fatal("the key is not the hash of the token")
		}
	}
	c.mu.Unlock()
	c.release(e)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) != 0 {
		t.Fatalf("%d entries are left after the request ended", len(c.entries))
	}
}

func TestSignIn_AtMostEightQuestionsAtOnce(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	f.delay.Store(int64(150 * time.Millisecond))
	c := testSignInChecker(t, f, time.Second, time.Minute, 5*time.Second, 8)
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		tok := mintFor(t, "user"+string(rune('a'+i%26))+string(rune('a'+i/26)), time.Hour)
		wg.Add(1)
		go func() { defer wg.Done(); askOnce(c, tok) }()
	}
	wg.Wait()
	if m := f.maxSeen.Load(); m > 8 {
		t.Fatalf("%d questions were open at once, the limit is 8", m)
	}
	if f.requests.Load() != 30 {
		t.Fatalf("%d questions for 30 tokens", f.requests.Load())
	}
}

// --- an open stream -------------------------------------------------------------------------

func openStream(t *testing.T, c *signInChecker, tokenDur time.Duration) (*streamRecorder, <-chan struct{}, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	w, done := serveStream(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", tokenDur)).WithContext(ctx))
	waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	return w, done, cancel
}

func TestSignIn_AnOpenStreamEndsWhenTheSignInEnds(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 200*time.Millisecond, time.Minute, time.Second, 8)
	w, done, cancel := openStream(t, c, time.Hour)
	defer cancel()
	select {
	case <-done:
		t.Fatalf("the stream ended while the answer was clear: %q", w.String())
	case <-time.After(700 * time.Millisecond):
	}
	f.set("ended")
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the stream was still open 3 s after the sign-in ended (interval 200 ms)")
	}
	if !strings.HasSuffix(w.String(), ": sign-in ended\n\n") {
		t.Fatalf("the stream did not end with the fixed comment: %q", w.String())
	}
}

func TestSignIn_AnOpenStreamEndsOnAnyOther401Too(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 200*time.Millisecond, time.Minute, time.Second, 8)
	w, done, cancel := openStream(t, c, time.Hour)
	defer cancel()
	f.set("expired")
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the stream stayed open after a 401 with another cause")
	}
	if !strings.HasSuffix(w.String(), ": sign-in ended\n\n") {
		t.Fatalf("body %q", w.String())
	}
}

func TestSignIn_UnknownWhileOpenKeepsTheStreamAndEndsItAfterTheGiveUp(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 100*time.Millisecond, 1500*time.Millisecond, 300*time.Millisecond, 8)
	w, done, cancel := openStream(t, c, time.Hour)
	defer cancel()
	f.set("500")
	select {
	case <-done:
		t.Fatalf("the stream ended long before the give-up time: %q", w.String())
	case <-time.After(800 * time.Millisecond):
	}
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("the stream was still open well after the give-up time without a clear answer")
	}
	if !strings.HasSuffix(w.String(), ": sign-in check unavailable\n\n") {
		t.Fatalf("body %q", w.String())
	}
}

func TestSignIn_AnAnswerThatComesBackBeforeTheGiveUpKeepsTheStream(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 100*time.Millisecond, 1500*time.Millisecond, 300*time.Millisecond, 8)
	w, done, cancel := openStream(t, c, time.Hour)
	defer cancel()
	f.set("500")
	time.Sleep(600 * time.Millisecond)
	f.set("clear")
	select {
	case <-done:
		t.Fatalf("the stream ended although the answer came back in time: %q", w.String())
	case <-time.After(2500 * time.Millisecond): // longer than the give-up time from the first failure
	}
}

func TestSignIn_TheTokensExpiryStillEndsTheStream(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Minute, time.Second, 8)
	w, done, cancel := openStream(t, c, 1500*time.Millisecond)
	defer cancel()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("the stream was still open 4 s after its token expired")
	}
	if !strings.HasSuffix(w.String(), ": token expired\n\n") {
		t.Fatalf("body %q", w.String())
	}
}

// --- the token is nowhere it must not be -----------------------------------------------------

func TestSignIn_TheTokenIsInNoLogLineAndNoResponse(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)
	for _, mode := range []string{"ended", "500", "hang", "redirect", "malformed401", "expired"} {
		f := newFakeSignIn(t, mode)
		c := testSignInChecker(t, f, time.Second, time.Minute, 200*time.Millisecond, 8)
		tok := mintFor(t, "alice-"+mode, time.Hour)
		w := serveOnce(signInRouter(authWith(c)), openRequest(tok))
		if strings.Contains(w.Body.String(), tok) || strings.Contains(buf.String(), tok) {
			t.Fatalf("%s: the token appears in the answer or in the log", mode)
		}
		if strings.Contains(buf.String(), "alice-"+mode) || strings.Contains(w.Body.String(), "alice-"+mode) {
			t.Fatalf("%s: the person's name appears in the answer or in the log", mode)
		}
	}
	if buf.Len() == 0 {
		t.Fatal("nothing was logged at all: the check above looked at an empty log")
	}
}

// --- configuration --------------------------------------------------------------------------

func TestSignIn_ConfigurationIsValidatedAndTheErrorRepeatsNoValue(t *testing.T) {
	for _, bad := range []string{"ftp://x/y", "http://", "/relative", "http://u:p@host/x", "http://host/x?a=1", "http://host/x#f", "not a url at all"} {
		t.Setenv(envSignInCheckURL, bad)
		_, on, err := loadSignInConfig()
		if err == nil || on {
			t.Errorf("%q was accepted", bad)
			continue
		}
		if strings.Contains(err.Error(), bad) {
			t.Errorf("the error repeats the value %q", bad)
		}
	}
	t.Setenv(envSignInCheckURL, "http://check.example.svc:8080/path")
	t.Setenv(envSignInCheckInterval, "7s")
	c, on, err := loadSignInConfig()
	if err != nil || !on || c.interval != 7*time.Second || c.giveUpAfter != time.Minute || c.timeout != 2*time.Second || c.maxInFlight != 8 {
		t.Fatalf("defaults and override wrong: %+v on=%v err=%v", c, on, err)
	}
}

// --- the start: one retry, then 503 at once ---------------------------------------------------

func TestSignIn_OneRetryAtTheStart(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	f.failFirst.Store(1)
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	ctx, cancel := context.WithCancel(context.Background())
	w, done := serveStream(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour)).WithContext(ctx))
	waitFor(t, "the stream to open after one failed question", 3*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	cancel()
	<-done
	if n := f.requests.Load(); n != 2 {
		t.Fatalf("%d questions, want 2 (the failed one and the retry)", n)
	}
}

func TestSignIn_NoAnswerTwiceIs503AtOnceAfterExactlyTwoQuestions(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	f.failFirst.Store(100)
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	start := time.Now()
	w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour)))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", w.Code)
	}
	if n := f.requests.Load(); n != 2 {
		t.Fatalf("%d questions, want exactly 2", n)
	}
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Fatalf("the 503 took %s, want within the 2 s limit of one question plus slack", d)
	}
}

// --- the whole way: nobody else closes the stream ----------------------------------------------

func TestSignIn_WholeWaySignOutEndsTheStreamAndTheReconnectGetsTheCause(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	interval := 200 * time.Millisecond
	c := testSignInChecker(t, f, interval, time.Minute, 2*time.Second, 8)
	tok := mintFor(t, "alice", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	router := signInRouter(authWith(c))
	w, done := serveStream(router, openRequest(tok).WithContext(ctx))
	waitFor(t, "the stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })

	time.Sleep(500 * time.Millisecond)
	signedOut := time.Now()
	f.endedTok.Store(tok, true)
	bound := time.Duration(float64(interval)*1.2) + 2*time.Second + 300*time.Millisecond // interval + spread + the limit of one question + slack
	select {
	case <-done:
	case <-time.After(bound):
		t.Fatalf("the stream was still open %s after the sign-out, the bound is interval + spread + 2 s", bound)
	}
	t.Logf("the stream ended %s after the sign-out", time.Since(signedOut))
	if !strings.HasSuffix(w.String(), ": sign-in ended\n\n") {
		t.Fatalf("the stream did not end with the fixed comment: %q", w.String())
	}

	want, err := os.ReadFile("testdata/session_ended_401.json")
	if err != nil {
		t.Fatal(err)
	}
	re := serveOnce(router, openRequest(tok))
	if re.Code != http.StatusUnauthorized || re.Body.String() != string(want) || re.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
		t.Fatalf("the reconnect got %d %q, want the 401 with the SessionEnded body byte for byte", re.Code, re.Body.String())
	}
}

func TestSignIn_OnlyTheEndedTokensStreamEnds(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 200*time.Millisecond, time.Minute, 2*time.Second, 8)
	a, b := mintFor(t, "alice", time.Hour), mintFor(t, "alice", 2*time.Hour) // one person, two devices
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelA()
	defer cancelB()
	router := signInRouter(authWith(c))
	wA, doneA := serveStream(router, openRequest(a).WithContext(ctxA))
	wB, doneB := serveStream(router, openRequest(b).WithContext(ctxB))
	waitFor(t, "both streams to open", 2*time.Second, func() bool {
		return strings.HasPrefix(wA.String(), ": connected\n\n") && strings.HasPrefix(wB.String(), ": connected\n\n")
	})
	f.endedTok.Store(a, true)
	select {
	case <-doneA:
	case <-time.After(3 * time.Second):
		t.Fatal("the ended token's stream stayed open")
	}
	select {
	case <-doneB:
		t.Fatalf("the other token's stream ended too: %q", wB.String())
	case <-time.After(1200 * time.Millisecond): // six intervals
	}
	if strings.Contains(wB.String(), "sign-in") {
		t.Fatalf("the other token's stream was told something: %q", wB.String())
	}
	cancelB()
	<-doneB
}

// --- repairs from the review ---------------------------------------------------------------------

// A: the question does not belong to the caller that started it.
func TestSignIn_AFirstCallerThatLeavesDoesNotSpoilTheAnswerForTheOthers(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	f.delay.Store(int64(300 * time.Millisecond))
	c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	e := c.acquire(mintFor(t, "alice", time.Hour), time.Now().Add(time.Hour))
	defer c.release(e)
	ctx1, cancel1 := context.WithCancel(context.Background())
	first := make(chan signInAnswer, 1)
	go func() { first <- c.fresh(ctx1, e, time.Time{}, c.sem) }()
	time.Sleep(60 * time.Millisecond)
	cancel1() // the first person closes the tab while the question is out
	if a := <-first; a.kind != signInUnknown {
		t.Fatalf("the caller that left got %v, want unknown for itself", a.kind)
	}
	if a := c.fresh(context.Background(), e, time.Time{}, c.sem); a.kind != signInClear {
		t.Fatalf("the second caller got kind %v, want the clear answer the question brought", a.kind)
	}
	if n := f.requests.Load(); n != 1 {
		t.Fatalf("%d questions, want 1: the second caller must join the question that was out", n)
	}
}

// B: one clock per token. Three tabs ask about once per interval together, not once each.
func TestSignIn_OneLoopPerTokenAndAllItsStreamsEndTogether(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 200*time.Millisecond, time.Minute, 2*time.Second, 8)
	tok := mintFor(t, "alice", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	router := signInRouter(authWith(c))
	var ws [3]*streamRecorder
	var dones [3]<-chan struct{}
	for i := range ws {
		ws[i], dones[i] = serveStream(router, openRequest(tok).WithContext(ctx))
	}
	waitFor(t, "three streams", 3*time.Second, func() bool {
		for _, w := range ws {
			if !strings.HasPrefix(w.String(), ": connected\n\n") {
				return false
			}
		}
		return true
	})
	before := f.requests.Load()
	time.Sleep(1050 * time.Millisecond)
	if n := f.requests.Load() - before; n > 7 {
		t.Fatalf("%d questions in about 1 s with an interval of 200 ms and three streams: one clock per token means at most 6 or 7, not one per stream", n)
	}
	f.endedTok.Store(tok, true)
	var ended [3]time.Time
	for i := range dones {
		select {
		case <-dones[i]:
			ended[i] = time.Now()
		case <-time.After(3 * time.Second):
			t.Fatalf("stream %d did not end", i)
		}
	}
	for i := 1; i < 3; i++ {
		if d := ended[i].Sub(ended[0]); d > 150*time.Millisecond || d < -150*time.Millisecond {
			t.Fatalf("streams of one token ended %s apart, they are told at once", d)
		}
	}
}

// B: at the start never an older "clear". The interval is long, so any reuse would show.
func TestSignIn_SomebodyWhoJustSignedOutCannotOpen(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, time.Minute, time.Hour, 2*time.Second, 8)
	tok := mintFor(t, "alice", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	router := signInRouter(authWith(c))
	w, done := serveStream(router, openRequest(tok).WithContext(ctx))
	waitFor(t, "the first stream", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	f.endedTok.Store(tok, true) // signed out everywhere, a moment after the last clear answer
	if r := serveOnce(router, openRequest(tok)); r.Code != http.StatusUnauthorized {
		t.Fatalf("a token that was just signed out opened a request: %d", r.Code)
	}
	cancel()
	<-done
}

// B: the loop ends with the last stream, nothing is left behind.
func TestSignIn_NothingIsLeftWhenTheLastStreamEnds(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 100*time.Millisecond, time.Minute, 2*time.Second, 8)
	router := signInRouter(authWith(c))
	base := runtime.NumGoroutine()
	var cancels []context.CancelFunc
	var dones []<-chan struct{}
	for i := 0; i < 6; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancels = append(cancels, cancel)
		w, d := serveStream(router, openRequest(mintFor(t, "user"+string(rune('a'+i%3)), time.Duration(i+1)*time.Hour)).WithContext(ctx))
		dones = append(dones, d)
		waitFor(t, "a stream", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
	}
	time.Sleep(300 * time.Millisecond)
	for _, cancel := range cancels {
		cancel()
	}
	for _, d := range dones {
		<-d
	}
	waitFor(t, "no entries left", 3*time.Second, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.entries) == 0
	})
	waitFor(t, "the goroutines to be back at their old number", 5*time.Second, func() bool {
		c.client.CloseIdleConnections() // the connections to the fake are the test's, not the check's
		return runtime.NumGoroutine() <= base+2
	})
}

// --- named causes ----------------------------------------------------------------------------------

func testSignInCheckerCfg(t *testing.T, f *fakeSignIn, cfg signInConfig) *signInChecker {
	t.Helper()
	cfg.url = f.srv.URL
	c, err := newSignInChecker(cfg, nil)
	if err != nil {
		t.Fatalf("newSignInChecker: %v", err)
	}
	return c
}

func baseSignInCfg() signInConfig {
	return signInConfig{interval: time.Second, giveUpAfter: time.Minute, timeout: 2 * time.Second, maxInFlight: 8}
}

func TestSignIn_EachNamedCauseOnItsOwnRefusesTheOpen(t *testing.T) {
	for _, cause := range []string{"SessionEnded", "TokenExpired", "TokenInvalid", "KeyNotPublished"} {
		t.Run(cause, func(t *testing.T) {
			f := newFakeSignIn(t, "cause="+cause)
			c := testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
			w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour)))
			if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), cause) {
				t.Fatalf("%s: status %d body %q, want the 401 passed on", cause, w.Code, w.Body.String())
			}
		})
	}
}

// signInOtherCauseIsNoAnswer is what the named-causes tests stand on: a 401 with a cause that is not named is
// a 503 at the start, for each of these, and the stream is not opened. The mutation test runs it with the old
// classifier (every cause ends) and requires it to fail.
func signInOtherCauseIsNoAnswer(t *testing.T) bool {
	t.Helper()
	for _, mode := range []string{"cause=TokenAudienceMismatch", "cause=TokenMissing", "cause=sessionended", "cause=Session Ended", "nocause401"} {
		f := newFakeSignIn(t, mode)
		c := testSignInChecker(t, f, time.Second, time.Minute, 300*time.Millisecond, 8)
		w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour)))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), ": connected") {
			return false
		}
	}
	return true
}

func TestSignIn_AnyOtherCauseOrNoCauseIsUnknownAtTheStart(t *testing.T) {
	if !signInOtherCauseIsNoAnswer(t) {
		t.Fatal("a 401 with a cause that is not named, or with none, was not treated as no answer (503)")
	}
}

func TestSignIn_MutationAListThatNamesEverythingTurnsTheOtherCauseTestRed(t *testing.T) {
	orig := signInClassify
	defer func() { signInClassify = orig }()
	signInClassify = func(c *signInChecker, status int, h http.Header, body []byte) signInAnswer {
		a := orig(c, status, h, body)
		if status == http.StatusUnauthorized && a.kind == signInUnknown && a.unexpected != "" && a.unexpected != signInNoCause {
			a.kind, a.body, a.challenge = signInRefused, body, `Bearer error="invalid_token"` // every cause ends
		}
		return a
	}
	if signInOtherCauseIsNoAnswer(t) {
		t.Fatal("the other-cause test still passed with every cause ending: it does not test what it says")
	}
}

func TestSignIn_AnotherCauseWhileOpenKeepsTheStreamUntilTheGiveUp(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 100*time.Millisecond, 1500*time.Millisecond, 300*time.Millisecond, 8)
	w, done, cancel := openStream(t, c, time.Hour)
	defer cancel()
	f.set("cause=TokenAudienceMismatch")
	select {
	case <-done:
		t.Fatalf("the stream ended on a cause that is not named: %q", w.String())
	case <-time.After(800 * time.Millisecond):
	}
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("the stream was still open well after the give-up time")
	}
	if !strings.HasSuffix(w.String(), ": sign-in check unavailable\n\n") {
		t.Fatalf("body %q", w.String())
	}
}

func TestSignIn_ANamedCauseWhileOpenEndsTheStream(t *testing.T) {
	for _, cause := range []string{"SessionEnded", "TokenExpired", "TokenInvalid", "KeyNotPublished"} {
		f := newFakeSignIn(t, "clear")
		c := testSignInChecker(t, f, 100*time.Millisecond, time.Minute, 300*time.Millisecond, 8)
		w, done, cancel := openStream(t, c, time.Hour)
		f.set("cause=" + cause)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the stream stayed open", cause)
		}
		cancel()
		if !strings.HasSuffix(w.String(), ": sign-in ended\n\n") {
			t.Fatalf("%s: body %q", cause, w.String())
		}
	}
}

func TestSignIn_TheListIsASettingAndANarrowListNarrows(t *testing.T) {
	f := newFakeSignIn(t, "cause=TokenExpired")
	cfg := baseSignInCfg()
	cfg.endingCauses = []string{"SessionEnded"}
	cfg.timeout = 300 * time.Millisecond
	c := testSignInCheckerCfg(t, f, cfg)
	if w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour))); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a cause outside the configured list must be no answer, got %d", w.Code)
	}
	f.set("cause=SessionEnded")
	if w := serveOnce(signInRouter(authWith(c)), openRequest(mintFor(t, "alice", time.Hour))); w.Code != http.StatusUnauthorized {
		t.Fatalf("a cause in the configured list must refuse, got %d", w.Code)
	}
}

func TestSignIn_TheListAndTheHeaderAreReadFromTheEnvironment(t *testing.T) {
	t.Setenv(envSignInCheckURL, "http://check.example.svc:8080/x")
	c, on, err := loadSignInConfig()
	if err != nil || !on || strings.Join(c.endingCauses, ",") != "SessionEnded,TokenExpired,TokenInvalid,KeyNotPublished" {
		t.Fatalf("defaults wrong: %+v on=%v err=%v", c, on, err)
	}
	t.Setenv(envSignInEndingCauses, " A , B,,C ")
	c, _, err = loadSignInConfig()
	if err != nil || strings.Join(c.endingCauses, ",") != "A,B,C" {
		t.Fatalf("list not read: %+v err=%v", c, err)
	}
	for _, bad := range []string{"Bad-Cause", "a b", strings.Repeat("x", 65), ",,"} {
		t.Setenv(envSignInEndingCauses, bad)
		_, _, err := loadSignInConfig()
		if err == nil {
			t.Errorf("%q was accepted", bad)
		} else if strings.Contains(err.Error(), bad) {
			t.Errorf("the error repeats the value %q", bad)
		}
	}
	for _, own := range []string{signInNoSecretCause, causeTokenAudienceMismatch} {
		t.Setenv(envSignInEndingCauses, "SessionEnded, "+own)
		if _, on, err := loadSignInConfig(); err == nil || on || !strings.Contains(err.Error(), own) {
			t.Errorf("%s in the list must stop the start, with an error that names it: on=%v err=%v", own, on, err)
		}
	}
	t.Setenv(envSignInEndingCauses, "A")
	t.Setenv(envSignInClearHeader, "X-Snowplow-Refreshes-Cause:SubscriptionMissing")
	if _, on, err := loadSignInConfig(); err == nil || on || !strings.Contains(err.Error(), envSignInClearHeader) || strings.Contains(err.Error(), "SubscriptionMissing") {
		t.Errorf("the setting of the older versions must stop the start, with an error that names it and not its value: on=%v err=%v", on, err)
	}
	t.Setenv(envSignInCheckURL, "")
	if _, on, err := loadSignInConfig(); on || err != nil {
		t.Errorf("with the check off the old setting must do nothing: on=%v err=%v", on, err)
	}
}

// --- the first ending cause is final ------------------------------------------------------------------

func TestSignIn_AStreamAlreadyToldToEndIsNotKeptByALaterClear(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	c := testSignInChecker(t, f, 100*time.Millisecond, time.Minute, 300*time.Millisecond, 8)
	e := c.acquire(mintFor(t, "alice", time.Hour), time.Now().Add(time.Hour))
	defer c.release(e)
	sub1 := c.subscribe(e)
	f.set("cause=SessionEnded")
	select {
	case m := <-sub1.ch:
		if m != "sign-in ended" {
			t.Fatalf("told %q", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the first stream was not told")
	}
	f.set("clear")         // another replica that has not seen the end yet
	sub2 := c.subscribe(e) // a stream of the same token that arrives after the end was seen
	select {
	case m := <-sub2.ch:
		if m != "sign-in ended" {
			t.Fatalf("told %q", m)
		}
	case <-time.After(time.Second):
		t.Fatal("a later stream of an ended token was kept by a clear answer")
	}
	c.unsubscribe(e, sub1)
	c.unsubscribe(e, sub2)
}

// --- the warning ---------------------------------------------------------------------------------------

func TestSignIn_AnotherCauseIsLoggedOnceAMinuteAndCleaned(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)
	long := "Weird-Cause_" + strings.Repeat("Z", 100)
	f := newFakeSignIn(t, "cause="+long)
	cfg := baseSignInCfg()
	cfg.timeout = 300 * time.Millisecond
	c := testSignInCheckerCfg(t, f, cfg)
	tok := mintFor(t, "alice", time.Hour)
	askOnce(c, tok)
	askOnce(c, tok)
	askOnce(c, tok)
	out := buf.String()
	if n := strings.Count(out, "is not in SIGN_IN_CHECK_ENDING_CAUSES"); n != 1 {
		t.Fatalf("%d warning lines for one cause in a minute, want 1: %q", n, out)
	}
	want := "WeirdCause" + strings.Repeat("Z", 54) // [A-Za-z0-9] only, 64 characters
	if !strings.Contains(out, "cause="+want) || strings.Contains(out, "Weird-Cause") || strings.Contains(out, want+"Z") {
		t.Fatalf("the cause is not cleaned and cut to 64: %q", out)
	}
	if strings.Contains(out, tok) {
		t.Fatal("the token is in the log")
	}
	// a cause without a letter or digit still gets its warning
	buf.Reset()
	f.set("cause=--..--")
	askOnce(c, tok)
	if out := buf.String(); strings.Count(out, "is not in SIGN_IN_CHECK_ENDING_CAUSES") != 1 || !strings.Contains(out, "cause=(none)") {
		t.Fatalf("a cause of special characters only is not logged: %q", out)
	}
	// many different causes: a bounded number of throttles
	for i := 0; i < 40; i++ {
		f.set("cause=Odd" + strconv.Itoa(i))
		c.logUnexpected(context.Background(), "Odd"+strconv.Itoa(i))
	}
	c.causeMu.Lock()
	n := len(c.causeLog)
	c.causeMu.Unlock()
	if n > signInMaxCauses+1 {
		t.Fatalf("%d throttles for unexpected causes, want at most %d", n, signInMaxCauses+1)
	}
}
