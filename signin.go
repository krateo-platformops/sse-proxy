package main

// An optional check that a person's sign-in still stands.
//
// A stream is opened with a token that was valid when it was checked, and stays open until that
// token expires. When a person ends all of their sign-ins, a stream on another device would stay
// open until then. With SIGN_IN_CHECK_URL set, sse-proxy asks one configured address, with the
// person's own token and WITHOUT any other parameter, whether the token still counts, when a
// stream opens and then at an interval while it stays open.
//
// The documented answers (the address is whatever the operator configures; nothing here knows
// who answers):
//
//	401 with a JSON Status body whose details.causes[0].reason is one of the NAMED ending causes
//	    (SIGN_IN_CHECK_ENDING_CAUSES): the token no longer counts. The body and the challenge are
//	    passed on to the caller byte for byte. Any other cause, or no cause, is unknown and is logged
//	    as a warning with the cause (a wrong setting at the other end must be seen at once, and
//	    must not end everybody's streams).
//	400 that says the token was accepted: the header SIGN_IN_CHECK_CLEAR_HEADER (Name:Value) when the
//	    answer has it, which then decides; otherwise a body that says that a required query
//	    parameter is missing. The token counts.
//	anything else (200 with an event stream, which is closed at once, other 4xx, 5xx, a redirect,
//	    no answer in time, a body that cannot be read): unknown.
//
// The first ending answer for a token is final for the streams that hold it: a later "clear" (another
// replica that has not seen the end yet) cannot keep them.
//
// Unknown at the start (after one retry) is a 503 and the stream is not opened. While streams are open there is
// ONE loop per token, asking every interval times 0.8 to 1.0, and telling all of that token's streams at once; an
// unknown answer is asked again, and the streams end after giveUpAfter without a clear answer. An answer at the
// start is never an older one: a person who has just signed out everywhere cannot open.
//
// The token goes only to the configured address: no redirect is followed, the environment's proxy
// is not used, the token is never written to a log line, an error text, a span or a metric, and
// the key under which answers are shared is a hash of the token that exists in memory only.
//
// Off by default: with no address nothing is asked and nothing changes.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

const (
	envSignInCheckURL         = "SIGN_IN_CHECK_URL"
	envSignInCheckInterval    = "SIGN_IN_CHECK_INTERVAL"
	envSignInCheckGiveUpAfter = "SIGN_IN_CHECK_GIVE_UP_AFTER"
	envSignInCheckTimeout     = "SIGN_IN_CHECK_TIMEOUT"
	envSignInCheckMaxInFlight = "SIGN_IN_CHECK_MAX_IN_FLIGHT"
	envSignInEndingCauses     = "SIGN_IN_CHECK_ENDING_CAUSES"
	envSignInClearHeader      = "SIGN_IN_CHECK_CLEAR_HEADER"

	// defaultSignInEndingCauses are the causes of a 401 that end a stream: the token no longer counts.
	defaultSignInEndingCauses = "SessionEnded,TokenExpired,TokenInvalid,KeyNotPublished"
	// defaultSignInClearHeader is the header (Name:Value) with which the other end says "the token counts".
	defaultSignInClearHeader = "X-Snowplow-Refreshes-Cause:SubscriptionMissing"
	// signInMaxCauses bounds the distinct unexpected causes that have a log throttle of their own.
	signInMaxCauses = 16

	defaultSignInCheckInterval    = 30 * time.Second
	defaultSignInCheckGiveUpAfter = 5 * time.Minute
	defaultSignInCheckTimeout     = 2 * time.Second
	defaultSignInCheckMaxInFlight = 8

	// signInUserAgent is the fixed User-Agent of every question.
	signInUserAgent = "sse-proxy"

	// signInMaxBody is how much of an answer is read. A Status body is a few hundred bytes.
	signInMaxBody = 4096
)

// signInChallengeRe is what a relayed challenge must look like to be passed on.
var signInChallengeRe = regexp.MustCompile(`^Bearer( error="[a-z_]{1,32}")?$`)

type signInKind int

const (
	signInClear signInKind = iota
	signInRefused
	signInUnknown
)

// signInAnswer is one answer. body and challenge are set when kind is signInRefused.
type signInAnswer struct {
	kind      signInKind
	body      []byte
	challenge string
	cause     string
	at        time.Time
	// unexpected is set on an unknown answer that came from a 401 whose cause is not an ending one: the
	// cause with everything but [A-Za-z0-9] removed, cut to 64 characters; signInNoCause when it had none.
	unexpected string
}

// signInNoCause stands for "a 401 without a cause" in answer.unexpected.
const signInNoCause = "-"

// sanitizeSignInCause keeps [A-Za-z0-9] of a cause, at most 64 characters.
func sanitizeSignInCause(s string) string {
	b := make([]byte, 0, 64)
	for i := 0; i < len(s) && len(b) < 64; i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b = append(b, c)
		}
	}
	return string(b)
}

// unexpectedSignInCause is the cause as it may be logged. One without a letter or digit counts as none, so that
// it still gets its warning.
func unexpectedSignInCause(s string) string {
	if c := sanitizeSignInCause(s); c != "" {
		return c
	}
	return signInNoCause
}

// signInChecker asks the configured address. Its zero value is not usable: use newSignInChecker.
type signInChecker struct {
	url         string
	interval    time.Duration
	giveUpAfter time.Duration
	timeout     time.Duration
	client      *http.Client
	sem         chan struct{}
	now         func() time.Time
	ending      map[string]bool // the causes of a 401 that end a stream
	clearHeader string          // canonical header name; "" = none
	clearValue  string

	causeMu  sync.Mutex
	causeLog map[string]*logThrottle // one throttle per unexpected cause, at most signInMaxCauses

	mu      sync.Mutex // guards entries and every entry's refs, subs and stop
	entries map[[sha256.Size]byte]*signInEntry

	refusals  metric.Int64Counter
	ended     metric.Int64Counter
	unknowns  metric.Int64Counter
	questions metric.Int64Counter
}

type signInConfig struct {
	url          string
	interval     time.Duration
	giveUpAfter  time.Duration
	timeout      time.Duration
	maxInFlight  int
	endingCauses []string
	clearHeader  string // Name:Value
}

// parseSignInCauses reads a comma list of causes: [A-Za-z0-9]{1,64} each. The error never repeats the value.
func parseSignInCauses(raw string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if len(p) > 64 || sanitizeSignInCause(p) != p {
			return nil, fmt.Errorf("%s must be a comma list of names made of letters and digits (at most 64 characters each)", envSignInEndingCauses)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s must name at least one cause", envSignInEndingCauses)
	}
	return out, nil
}

// splitSignInClearHeader reads Name:Value. The error never repeats the value.
func splitSignInClearHeader(raw string) (name, value string, err error) {
	i := strings.Index(raw, ":")
	if i <= 0 {
		return "", "", fmt.Errorf("%s must be Name:Value", envSignInClearHeader)
	}
	name, value = strings.TrimSpace(raw[:i]), strings.TrimSpace(raw[i+1:])
	if name == "" || value == "" || strings.ContainsAny(name, " \t\r\n") || strings.ContainsAny(value, "\r\n") {
		return "", "", fmt.Errorf("%s must be Name:Value", envSignInClearHeader)
	}
	return http.CanonicalHeaderKey(name), value, nil
}

// loadSignInConfig reads the environment. An empty address is "off" (ok false). An address that is
// not an http(s) URL with a host and nothing else is an error: a misconfigured check must not
// start half-working, and the token must not be sent to something that is not an address.
func loadSignInConfig() (signInConfig, bool, error) {
	raw := strings.TrimSpace(getEnv(envSignInCheckURL, ""))
	if raw == "" {
		return signInConfig{}, false, nil
	}
	if err := validateSignInURL(raw); err != nil {
		return signInConfig{}, false, err
	}
	c := signInConfig{
		url:         raw,
		interval:    getEnvDuration(envSignInCheckInterval, defaultSignInCheckInterval),
		giveUpAfter: getEnvDuration(envSignInCheckGiveUpAfter, defaultSignInCheckGiveUpAfter),
		timeout:     getEnvDuration(envSignInCheckTimeout, defaultSignInCheckTimeout),
		maxInFlight: defaultSignInCheckMaxInFlight,
	}
	if v := strings.TrimSpace(getEnv(envSignInCheckMaxInFlight, "")); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 {
			c.maxInFlight = n
		}
	}
	if c.interval <= 0 || c.giveUpAfter <= 0 || c.timeout <= 0 {
		return signInConfig{}, false, fmt.Errorf("%s, %s and %s must be positive durations", envSignInCheckInterval, envSignInCheckGiveUpAfter, envSignInCheckTimeout)
	}
	causes, err := parseSignInCauses(getEnv(envSignInEndingCauses, defaultSignInEndingCauses))
	if err != nil {
		return signInConfig{}, false, err
	}
	c.endingCauses = causes
	c.clearHeader = strings.TrimSpace(getEnv(envSignInClearHeader, defaultSignInClearHeader))
	if _, _, err := splitSignInClearHeader(c.clearHeader); err != nil {
		return signInConfig{}, false, err
	}
	return c, true, nil
}

// validateSignInURL accepts an absolute http or https URL that has a host and no user info, query or
// fragment. The error never repeats the value.
func validateSignInURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s is not a valid URL", envSignInCheckURL)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an absolute http or https URL with a host", envSignInCheckURL)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(raw, "?") {
		return fmt.Errorf("%s must not carry user info, a query or a fragment", envSignInCheckURL)
	}
	return nil
}

// newSignInChecker builds the checker. client may be nil (a dedicated one is built); a test passes
// its own transport. Redirects are never followed and the environment's proxy is never used.
func newSignInChecker(c signInConfig, client *http.Client) (*signInChecker, error) {
	if err := validateSignInURL(c.url); err != nil {
		return nil, err
	}
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		tr.MaxResponseHeaderBytes = 16 << 10
		client = &http.Client{Transport: tr}
	} else {
		cp := *client
		client = &cp
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Timeout = 0 // the per-question context carries the limit
	if c.maxInFlight <= 0 {
		c.maxInFlight = defaultSignInCheckMaxInFlight
	}
	if len(c.endingCauses) == 0 {
		c.endingCauses, _ = parseSignInCauses(defaultSignInEndingCauses)
	}
	if c.clearHeader == "" {
		c.clearHeader = defaultSignInClearHeader
	}
	hn, hv, err := splitSignInClearHeader(c.clearHeader)
	if err != nil {
		return nil, err
	}
	ending := map[string]bool{}
	for _, cause := range c.endingCauses {
		ending[cause] = true
	}
	meter := otel.GetMeterProvider().Meter(meterName)
	mk := func(name, desc string) (metric.Int64Counter, error) {
		return meter.Int64Counter(name, metric.WithDescription(desc))
	}
	refusals, err := mk("sse_proxy_sign_in_refusals_total", "Streams refused at the start because the sign-in check said the token no longer counts.")
	if err != nil {
		return nil, err
	}
	ended, err := mk("sse_proxy_streams_ended_sign_in_total", "Open streams ended because the sign-in check said the token no longer counts, or could not answer for too long.")
	if err != nil {
		return nil, err
	}
	unknowns, err := mk("sse_proxy_sign_in_unknown_total", "Sign-in questions that got no clear answer.")
	if err != nil {
		return nil, err
	}
	questions, err := mk("sse_proxy_sign_in_questions_total", "Sign-in questions sent.")
	if err != nil {
		return nil, err
	}
	return &signInChecker{
		url:         c.url,
		interval:    c.interval,
		giveUpAfter: c.giveUpAfter,
		timeout:     c.timeout,
		client:      client,
		sem:         make(chan struct{}, c.maxInFlight),
		now:         time.Now,
		ending:      ending,
		clearHeader: hn,
		clearValue:  hv,
		causeLog:    map[string]*logThrottle{},
		entries:     map[[sha256.Size]byte]*signInEntry{},
		refusals:    refusals,
		ended:       ended,
		unknowns:    unknowns,
		questions:   questions,
	}, nil
}

// nextDelay is the wait before the next question about a token whose streams are open: the interval
// times a number between 0.8 and 1.0, so the bound for ending a stream is the interval plus the limit of
// one question, whatever the number of tabs, and different tokens do not all ask in the same second.
func (c *signInChecker) nextDelay() time.Duration {
	f := 0.8 + 0.2*rand.Float64() // #nosec G404 -- spreads the questions over time, protects nothing
	return time.Duration(float64(c.interval) * f)
}

// signInQuestion is one question on its way to the address, shared by everybody who needs an answer
// that is not older than the moment they asked for it.
type signInQuestion struct {
	started time.Time
	done    chan struct{}
	ans     signInAnswer // valid after done is closed
}

// signInEntry is everything about one token: the question in flight, and, while it has streams, the
// one loop that asks about it. There is ONE clock per token, not one per stream.
type signInEntry struct {
	key   [sha256.Size]byte
	token string // kept only while the entry exists; never logged

	qmu      sync.Mutex
	inflight *signInQuestion

	// guarded by signInChecker.mu
	refs      int // requests that hold the entry (a stream holds one for its whole life)
	subs      map[*signInSub]struct{}
	stop      context.CancelFunc // ends the loop; non-nil while the loop runs
	lastClear time.Time          // the time of the last clear ANSWER (not of its reuse)
	endedBy   string             // set by the first ending answer; final while the entry exists
}

// acquire returns the entry of token and counts a holder. release must follow.
func (c *signInChecker) acquire(token string) *signInEntry {
	key := sha256.Sum256([]byte(token))
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil {
		e = &signInEntry{key: key, token: token, subs: map[*signInSub]struct{}{}}
		c.entries[key] = e
	}
	e.refs++
	return e
}

func (c *signInChecker) release(e *signInEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e.refs--
	if e.refs <= 0 && len(e.subs) == 0 {
		if e.stop != nil {
			e.stop()
			e.stop = nil
		}
		delete(c.entries, e.key)
	}
}

// fresh returns an answer to a question that STARTED at or after `since`: the one in flight when it
// began late enough, else a new one. A question that began before `since` is waited for and not used,
// so nobody is let in by an answer older than their own request. The question runs on a context of its
// own (the limit of one question), never on a caller's: a caller that leaves does not turn the answer
// into "unknown" for the others. A caller waits only as long as its own ctx allows.
func (c *signInChecker) fresh(ctx context.Context, e *signInEntry, since time.Time) signInAnswer {
	for {
		e.qmu.Lock()
		q := e.inflight
		if q != nil && !q.started.Before(since) {
			e.qmu.Unlock()
			return c.wait(ctx, q)
		}
		if q != nil { // older than the request: let it finish, then start our own
			e.qmu.Unlock()
			select {
			case <-q.done:
				continue
			case <-ctx.Done():
				return signInAnswer{kind: signInUnknown, at: c.now()}
			}
		}
		q = &signInQuestion{started: c.now(), done: make(chan struct{})}
		e.inflight = q
		e.qmu.Unlock()
		go func() {
			qctx := context.WithoutCancel(ctx)
			q.ans = c.ask(qctx, e.token)
			e.qmu.Lock()
			e.inflight = nil
			e.qmu.Unlock()
			close(q.done)
		}()
		return c.wait(ctx, q)
	}
}

func (c *signInChecker) wait(ctx context.Context, q *signInQuestion) signInAnswer {
	select {
	case <-q.done:
		return q.ans
	case <-ctx.Done():
		return signInAnswer{kind: signInUnknown, at: c.now()}
	}
}

// checkAtOpen is the question asked when a request arrives: always a fresh one (or one that started
// after the request arrived), never an older "clear". If the first gets no clear answer, ONE retry
// follows after a short pause, the whole inside one question's limit; what is still unknown is a 503
// at once. The entry is returned held; the caller releases it when the request is over (a refused or
// unknown request releases it at once).
func (c *signInChecker) checkAtOpen(ctx context.Context, token string) (signInAnswer, *signInEntry) {
	arrived := c.now()
	e := c.acquire(token)
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	a := c.fresh(ctx, e, arrived)
	if a.kind == signInUnknown {
		pause := c.timeout / 10
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > pause {
			select {
			case <-time.After(pause):
				a = c.fresh(ctx, e, c.now())
			case <-ctx.Done():
			}
		}
	}
	if a.kind == signInClear {
		c.mu.Lock()
		if a.at.After(e.lastClear) {
			e.lastClear = a.at
		}
		c.mu.Unlock()
		return a, e
	}
	c.release(e)
	return a, nil
}

// signInSub is one open stream's end of the check. ch gets the fixed comment text, once, when the
// stream must end.
type signInSub struct {
	ch chan string
}

// subscribe registers a stream on the token's entry and starts the token's loop if it is not running.
func (c *signInChecker) subscribe(e *signInEntry) *signInSub {
	sub := &signInSub{ch: make(chan string, 1)}
	c.mu.Lock()
	defer c.mu.Unlock()
	e.subs[sub] = struct{}{}
	if e.endedBy != "" { // the token's end was already seen: a stream that arrives now is told at once
		sub.ch <- e.endedBy
		c.ended.Add(context.Background(), 1)
		return sub
	}
	if e.stop == nil {
		ctx, cancel := context.WithCancel(context.Background())
		e.stop = cancel
		go c.loop(ctx, e)
	}
	return sub
}

func (c *signInChecker) unsubscribe(e *signInEntry, sub *signInSub) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(e.subs, sub)
	if len(e.subs) == 0 && e.stop != nil {
		e.stop()
		e.stop = nil
	}
}

// loop asks about the token while it has streams, and tells all of them at once. It ends when its
// context is cancelled (the last stream left) and after it has told the streams to end.
func (c *signInChecker) loop(ctx context.Context, e *signInEntry) {
	timer := time.NewTimer(c.nextDelay())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		a := c.fresh(ctx, e, c.now())
		if ctx.Err() != nil {
			return
		}
		reason := ""
		c.mu.Lock()
		switch a.kind {
		case signInClear:
			if a.at.After(e.lastClear) {
				e.lastClear = a.at
			}
		case signInRefused:
			reason = "sign-in ended"
			e.endedBy = reason // final: a later "clear" from another replica cannot keep these streams
		default:
			if c.now().Sub(e.lastClear) >= c.giveUpAfter {
				reason = "sign-in check unavailable"
			}
		}
		n := 0
		if reason != "" {
			for sub := range e.subs {
				select {
				case sub.ch <- reason:
				default:
				}
				n++
			}
		}
		c.mu.Unlock()
		if reason != "" {
			c.ended.Add(ctx, int64(n))
			if a.kind == signInRefused {
				slogInfo("sse", "streams ended: the sign-in check refused the token", slog.String("cause", truncate(a.cause, 64)), slog.Int("streams", n))
			} else {
				slogWarnCtx(ctx, "sse", "streams ended: the sign-in check gave no clear answer for too long", slog.Int("streams", n))
			}
		}
		timer.Reset(c.nextDelay())
	}
}

// signInWatch is the check's hold on one request: the entry of its token, held until the request is over.
type signInWatch struct {
	checker *signInChecker
	entry   *signInEntry
}

type signInCtxKey struct{}

func withSignInWatch(ctx context.Context, w *signInWatch) context.Context {
	return context.WithValue(ctx, signInCtxKey{}, w)
}

func signInWatchFrom(ctx context.Context) (*signInWatch, bool) {
	w, ok := ctx.Value(signInCtxKey{}).(*signInWatch)
	return w, ok && w != nil
}

// subscribe is called by a stream; the returned func must be called when the stream ends.
func (w *signInWatch) subscribe() (*signInSub, func()) {
	sub := w.checker.subscribe(w.entry)
	return sub, func() { w.checker.unsubscribe(w.entry, sub) }
}

// ask sends one question. It takes one of the in-flight places, waiting for it no longer than the
// question's own limit.
func (c *signInChecker) ask(ctx context.Context, token string) signInAnswer {
	qctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	unknown := signInAnswer{kind: signInUnknown, at: c.now()}
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-qctx.Done():
		c.unknowns.Add(ctx, 1)
		return unknown
	}
	c.questions.Add(ctx, 1)
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, c.url, nil)
	if err != nil {
		c.unknowns.Add(ctx, 1)
		return unknown
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", signInUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		// err's text can repeat the address; it is not logged, and it never holds the token.
		c.unknowns.Add(ctx, 1)
		return unknown
	}
	defer resp.Body.Close()
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		// live updates or the cache are off at the other end: nothing was checked, and the body
		// never ends. Nothing is read; the deferred Close ends the connection.
		c.unknowns.Add(ctx, 1)
		return unknown
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, signInMaxBody+1))
	if rerr != nil || len(body) > signInMaxBody {
		c.unknowns.Add(ctx, 1)
		return unknown
	}
	a := signInClassify(c, resp.StatusCode, resp.Header, body)
	a.at = c.now()
	if a.kind == signInUnknown {
		c.unknowns.Add(ctx, 1)
		if a.unexpected != "" {
			c.logUnexpected(ctx, a.unexpected)
		}
	}
	return a
}

// logUnexpected warns that the other end answered 401 with a cause that is not an ending one (or with none),
// so a wrong setting is seen at once. One line a minute per cause, at most signInMaxCauses causes with a
// throttle of their own, the rest share one; the cause is [A-Za-z0-9] only and at most 64 characters.
func (c *signInChecker) logUnexpected(ctx context.Context, cause string) {
	key := cause
	c.causeMu.Lock()
	th := c.causeLog[key]
	if th == nil {
		if len(c.causeLog) >= signInMaxCauses {
			key = "other"
			th = c.causeLog[key]
		}
		if th == nil {
			th = newLogThrottle(time.Minute)
			c.causeLog[key] = th
		}
	}
	c.causeMu.Unlock()
	ok, suppressed := th.allow(c.now())
	if !ok {
		return
	}
	shown := cause
	if cause == signInNoCause {
		shown = "(none)"
	}
	slogWarnCtx(ctx, "sse", "sign-in check: the other end refused the token with a cause that is not in "+envSignInEndingCauses+"; treated as no answer",
		slog.String("cause", shown), slog.Int64("suppressed_since_last_log", suppressed))
}

// signInClassify is classifySignInAnswer; a variable so that a test can swap in a wrong one and see the
// tests turn red (the mutation test).
var signInClassify = classifySignInAnswer

// classifySignInAnswer maps the documented answers. Anything it does not recognise is unknown.
func classifySignInAnswer(c *signInChecker, status int, h http.Header, body []byte) signInAnswer {
	switch status {
	case http.StatusUnauthorized:
		var st struct {
			Details struct {
				Causes []struct {
					Reason string `json:"reason"`
				} `json:"causes"`
			} `json:"details"`
		}
		if json.Unmarshal(body, &st) != nil || len(st.Details.Causes) == 0 {
			return signInAnswer{kind: signInUnknown, unexpected: signInNoCause}
		}
		cause := st.Details.Causes[0].Reason
		if cause == "" {
			return signInAnswer{kind: signInUnknown, unexpected: signInNoCause}
		}
		if len(cause) > 64 || !c.ending[cause] {
			return signInAnswer{kind: signInUnknown, unexpected: unexpectedSignInCause(cause)}
		}
		challenge := h.Get("WWW-Authenticate")
		if !signInChallengeRe.MatchString(challenge) {
			challenge = `Bearer error="invalid_token"`
		}
		return signInAnswer{kind: signInRefused, body: append([]byte(nil), body...), challenge: challenge, cause: cause}
	case http.StatusBadRequest:
		if vals := h.Values(c.clearHeader); len(vals) > 0 {
			// the header decides, whatever the text says
			if len(vals) == 1 && strings.TrimSpace(vals[0]) == c.clearValue {
				return signInAnswer{kind: signInClear}
			}
			return signInAnswer{kind: signInUnknown}
		}
		if strings.Contains(string(body), "missing 'sub' query parameter") {
			return signInAnswer{kind: signInClear}
		}
	}
	return signInAnswer{kind: signInUnknown}
}

// writeRefusal passes a refused answer on to the caller: 401, the other end's body byte for byte
// and its challenge.
func (a signInAnswer) writeRefusal(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", a.challenge)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write(a.body)
}
