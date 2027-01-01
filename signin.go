package main

// An optional check that a person's sign-in still stands, for every route that takes a token.
//
// With SIGN_IN_CHECK_URL set, tokens issued before a person's sign-out stop working: sse-proxy asks one
// configured address, with the person's own token and WITHOUT any other parameter, whether the token still counts: for an
// ordinary route when it has no answer of the last signInShareFor, for a stream whenever one opens and
// then at an interval while it stays open.
//
// The documented answers (the address is whatever the operator configures; nothing here knows
// who answers):
//
//	the header X-Snowplow-Sign-In: current, once and with exactly this value, on a 400, or on a 401
//	    whose one cause is TokenAudienceMismatch (a token made out to this proxy, which the other end
//	    does not accept for itself): the other end has looked, and the token counts. This is the ONLY
//	    proof of it; no text and no other header is.
//	401 with a JSON Status body whose details.causes[0].reason is one of the NAMED ending causes
//	    (SIGN_IN_CHECK_ENDING_CAUSES): the token no longer counts. The body and the challenge are
//	    passed on to the caller byte for byte. Any other cause, or no cause, is unknown and is logged
//	    as a warning with the cause (a wrong setting at the other end must be seen at once, and
//	    must not end everybody's streams). A body longer than signInKeepBody goes to the request that
//	    asked; a request that uses the answer again gets a short one with the same status and cause.
//	401 with the one cause SessionCredentialMissing: the other end has looked and knows no sign-in of
//	    the token's person. Not an end: the sign-in may be so new that it has not been seen yet.
//	503 with the one cause SignInBlocked: the person is blocked. A clear no, which can be lifted.
//	anything else (a 400 without the header, 200 with an event stream, which is closed at once, other
//	    4xx, any other 5xx, a redirect, no answer in time, a body that cannot be read): unknown.
//
// What is remembered, per token (signInMemo):
//
//	SessionEnded is final until the token's exp. No later answer undoes it (another replica may not
//	    have seen the end yet), and a full table does not push it out.
//	The other ending causes can pass by themselves (a clock that is behind refuses a new token for a
//	    few seconds). Such an answer is shared for signInShareFor, and a later one replaces it.
//	"No sign-in known" is shared for signInUnknownFor and is never final. The caller is answered 503
//	    while the token is younger than signInNewToken, else the other end's own 401. An open stream
//	    ends when two such answers in a row began at least signInAskAgain apart; one that nobody
//	    answered in between does not count.
//	"Blocked" is shared for signInUnknownFor and is never final. It takes the place of an older "counts",
//	    and ends the token's open streams at once.
//	"Counts" is shared for signInShareFor, from the START of its question. When nobody answers, an
//	    ordinary route goes on with it until it is signInGrace old; using it does not renew it.
//
// At most signInMaxMemos answers are remembered. In a full table a "counts" gives way; an answer that keeps
// a token out gets a place beyond that number, up to signInMaxNos in all. An answer without a place is used for
// the request that asked, and the next one asks again: SessionEnded without a place holds only as long as the other
// end goes on saying it. An older question that is still running learns of a newer answer that keeps the token out,
// whether that one had a place or not.
//
// An ordinary route that has neither is answered 503. A stream is never opened on an older "counts":
// unknown at the start (after one retry) is a 503. While streams are open there is ONE loop per token,
// asking every interval times 0.8 to 1.0, and after an unknown answer every signInAskAgain; the streams
// end giveUpAfter after the last "counts". An ending answer ends all of the token's streams at once,
// whichever request brought it.
//
// The token goes only to the configured address: no redirect is followed, the environment's proxy
// is not used, the token is never written to a log line, an error text, a span or a metric, and
// the key under which answers are shared is a hash of the token
// (signInKey) that exists in memory only. The token
// itself is kept only while a request or a stream needs it.
//
// Off by default: with no address nothing is asked and nothing changes.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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

	"github.com/krateo-platformops/plumbing/http/response"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	envSignInCheckURL         = "SIGN_IN_CHECK_URL"
	envSignInCheckInterval    = "SIGN_IN_CHECK_INTERVAL"
	envSignInCheckGiveUpAfter = "SIGN_IN_CHECK_GIVE_UP_AFTER"
	envSignInCheckTimeout     = "SIGN_IN_CHECK_TIMEOUT"
	envSignInCheckMaxInFlight = "SIGN_IN_CHECK_MAX_IN_FLIGHT"
	envSignInEndingCauses     = "SIGN_IN_CHECK_ENDING_CAUSES"
	// envSignInClearHeader is not a setting any more. With an address set, the start fails while it is there (loadSignInConfig).
	envSignInClearHeader = "SIGN_IN_CHECK_CLEAR_HEADER"

	// defaultSignInEndingCauses are the causes of a 401 that end a stream: the token no longer counts.
	defaultSignInEndingCauses = "SessionEnded,TokenExpired,TokenInvalid,KeyNotPublished"
	// signInCurrentHeader and signInCurrentValue are how the other end says "I have looked, and the token
	// counts". Fixed: a setting could name a header that is sent without looking.
	signInCurrentHeader = "X-Snowplow-Sign-In"
	signInCurrentValue  = "current"
	// signInFinalCause is the one ending cause that never passes.
	signInFinalCause = "SessionEnded"

	// signInNoSecretStatus and signInNoSecretCause are how the other end says that it knows no sign-in of
	// the token's person.
	signInNoSecretStatus = http.StatusUnauthorized
	signInNoSecretCause  = "SessionCredentialMissing"
	// signInBlockedStatus and signInBlockedCause are how it says that the person is blocked.
	signInBlockedStatus = http.StatusServiceUnavailable
	signInBlockedCause  = "SignInBlocked"
	// signInMaxCauses bounds the distinct unexpected causes that have a log throttle of their own.
	signInMaxCauses = 16

	defaultSignInCheckInterval    = 30 * time.Second
	defaultSignInCheckGiveUpAfter = time.Minute
	defaultSignInCheckTimeout     = 2 * time.Second
	defaultSignInCheckMaxInFlight = 8

	// signInShareFor is how long an ordinary route uses an answer again, from the start of its question.
	signInShareFor = 5 * time.Second
	// signInGrace is how old a "counts" may be, from the start of its question, for an ordinary route
	// while nobody answers.
	signInGrace = 30 * time.Second
	// signInOrdinaryWait is the longest an ordinary route waits for an answer, the retry included.
	signInOrdinaryWait = time.Second
	// signInUnknownFor is how long ordinary routes do not ask again about a token nobody answered for.
	signInUnknownFor = 2 * time.Second
	// signInAskAgain is the longest wait of a token's loop after an unknown answer.
	signInAskAgain = 5 * time.Second
	// signInNewToken is the age (by iat) below which a token's sign-in may not have been seen yet.
	signInNewToken = 30 * time.Second
	// signInOrdinaryInFlight bounds the questions ordinary routes have out at once. Streams have places of
	// their own (SIGN_IN_CHECK_MAX_IN_FLIGHT), so neither keeps the other waiting.
	signInOrdinaryInFlight = 32
	// signInMaxMemos bounds the remembered answers. An answer that keeps a token out is kept beyond it.
	signInMaxMemos = 10000
	// signInMaxNos is the hard limit of the table, the answers that keep a token out included. One takes at
	// most about 0.85 KB: the memo 208 bytes, a body of up to signInKeepBody, challenge and cause 48, and up to
	// 100 for its place in the map. So a full table is at most about 17 MB (about 11 MB with bodies of 250 bytes),
	// and up to twice that between two collections.
	signInMaxNos = 20000
	// signInLookAgain is how long a full table is not looked through again when nothing could give way.
	signInLookAgain = time.Second
	// signInSweepEvery is how often the answers nobody can use any more are dropped.
	signInSweepEvery = time.Minute

	// signInUserAgent is the fixed User-Agent of every question.
	signInUserAgent = "sse-proxy"

	// signInMaxBody is how much of an answer is read. A Status body is a few hundred bytes.
	signInMaxBody = 4096
	// signInKeepBody is the longest body that is remembered, so the table's number of answers is also a limit
	// in bytes. A longer one goes to the request that asked, and a short one takes its place in the table.
	signInKeepBody = 512
)

// signInChallengeRe is what a relayed challenge must look like to be passed on.
var signInChallengeRe = regexp.MustCompile(`^Bearer( error="[a-z_]{1,32}")?$`)

type signInKind int

const (
	signInUnknown signInKind = iota // the zero value: an answer nobody filled in lets nobody in
	signInClear
	signInRefused
	signInNoSecret // no sign-in of the person is known
	signInBlocked  // the person is blocked
)

// signInAnswer is one answer. body is set when kind is signInRefused, signInNoSecret or signInBlocked,
// challenge when it is signInRefused or signInNoSecret.
type signInAnswer struct {
	kind      signInKind
	body      []byte
	challenge string
	cause     string
	at        time.Time
	// unexpected is set on an unknown answer that came from a 401 whose cause is not an ending one: the
	// cause with everything but [A-Za-z0-9] removed, cut to 64 characters; signInNoCause when it had none.
	unexpected string
	// why is, on an unknown answer, one of a few fixed words for the log.
	why string
	// stale is set when an ordinary route goes on with an older "counts" because nobody answered.
	stale bool
}

// toKeep is the answer as it is remembered: a body longer than signInKeepBody becomes a short one with the same
// status and cause. Everything else about the answer stays.
func (a signInAnswer) toKeep() signInAnswer {
	if len(a.body) <= signInKeepBody {
		return a
	}
	code, reason, message := http.StatusUnauthorized, "Unauthorized", "the sign-in check refused the token"
	if a.kind == signInBlocked {
		code, reason, message = http.StatusServiceUnavailable, "ServiceUnavailable", "the person is blocked"
	}
	// the cause is one of the named ones: letters and digits only, at most 64
	a.body = []byte(fmt.Sprintf(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":%q,"reason":%q,"code":%d,"details":{"causes":[{"reason":%q}]}}`+"\n",
		message, reason, code, a.cause))
	return a
}

// final reports whether the answer can never change for this token.
func (a signInAnswer) final() bool { return a.kind == signInRefused && a.cause == signInFinalCause }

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
	sem         chan struct{} // places for the questions of streams
	semOrdinary chan struct{} // places for the questions of ordinary routes
	now         func() time.Time
	ending      map[string]bool // the causes of a 401 that end a stream
	noAnswerLog *logThrottle    // the requests refused because nobody answered
	noSecretLog *logThrottle    // the requests refused because no sign-in of the person is known

	refusedLog map[string]*logThrottle // the refused requests, one throttle per cause; never changed after the start

	causeMu  sync.Mutex
	causeLog map[string]*logThrottle // one throttle per unexpected cause, at most signInMaxCauses

	mu        sync.Mutex // guards entries, every entry's refs, subs, stop and lastClear, and memos
	entries   map[[sha256.Size]byte]*signInEntry
	memos     map[[sha256.Size]byte]*signInMemo
	maxMemos  int
	maxNos    int
	noneUntil [2]time.Time // until when no memo of rank 0 or 1 is looked for
	running   map[[sha256.Size]byte]map[*signInQuestion]struct{}
	notStored metric.Int64Counter
	fullLog   *logThrottle
	lastSweep time.Time

	refusals  metric.Int64Counter
	ended     metric.Int64Counter
	unknowns  metric.Int64Counter
	questions metric.Int64Counter
	noAnswers metric.Int64Counter
	stales    metric.Int64Counter
	noSecrets metric.Int64Counter
}

type signInConfig struct {
	url          string
	interval     time.Duration
	giveUpAfter  time.Duration
	timeout      time.Duration
	maxInFlight  int
	endingCauses []string
}

// parseSignInCauses reads a comma list of causes: [A-Za-z0-9]{1,64} each. The error never repeats
// a value it does not know.
func parseSignInCauses(raw string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == signInNoSecretCause || p == causeTokenAudienceMismatch {
			return nil, fmt.Errorf("%s must not name %s or %s: each has a meaning of its own", envSignInEndingCauses, signInNoSecretCause, causeTokenAudienceMismatch)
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
	if strings.TrimSpace(getEnv(envSignInClearHeader, "")) != "" {
		return signInConfig{}, false, fmt.Errorf("%s is no longer a setting: only the header %s: %s says that a token counts; remove it", envSignInClearHeader, signInCurrentHeader, signInCurrentValue)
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
	ending := map[string]bool{}
	for _, cause := range c.endingCauses {
		ending[cause] = true
	}
	refusedLog := map[string]*logThrottle{signInBlockedCause: newLogThrottle(time.Minute)}
	for cause := range ending {
		refusedLog[cause] = newLogThrottle(time.Minute)
	}
	meter := otel.GetMeterProvider().Meter(meterName)
	mk := func(name, desc string) (metric.Int64Counter, error) {
		return meter.Int64Counter(name, metric.WithDescription(desc))
	}
	refusals, err := mk("sse_proxy_sign_in_refusals_total", "Requests refused because the sign-in check said the token no longer counts, by route.")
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
	noAnswers, err := mk("sse_proxy_sign_in_unavailable_total", "Requests refused because the sign-in check gave no clear answer, by route.")
	if err != nil {
		return nil, err
	}
	stales, err := mk("sse_proxy_sign_in_stale_total", "Requests served on an older answer because the sign-in check gave no clear one, by route.")
	if err != nil {
		return nil, err
	}
	noSecrets, err := mk("sse_proxy_sign_in_not_found_total", "Requests refused because the sign-in check knows no sign-in of the token's person, by route and status.")
	if err != nil {
		return nil, err
	}
	notStored, err := mk("sse_proxy_sign_in_not_stored_total", "Answers of the sign-in check that found no place in the full table.")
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
		semOrdinary: make(chan struct{}, signInOrdinaryInFlight),
		noAnswerLog: newLogThrottle(time.Minute),
		noSecretLog: newLogThrottle(time.Minute),
		refusedLog:  refusedLog,
		memos:       map[[sha256.Size]byte]*signInMemo{},
		maxMemos:    signInMaxMemos,
		maxNos:      signInMaxNos,
		running:     map[[sha256.Size]byte]map[*signInQuestion]struct{}{},
		notStored:   notStored,
		fullLog:     newLogThrottle(time.Minute),
		now:         time.Now,
		ending:      ending,
		causeLog:    map[string]*logThrottle{},
		entries:     map[[sha256.Size]byte]*signInEntry{},
		refusals:    refusals,
		ended:       ended,
		unknowns:    unknowns,
		questions:   questions,
		noAnswers:   noAnswers,
		stales:      stales,
		noSecrets:   noSecrets,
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
	// newerNo is the answer to a later question that keeps the token out, when it came first; guarded by
	// signInChecker.mu.
	newerNo *signInAnswer
}

// signInEntry is everything about one token: the question in flight, and, while it has streams, the
// one loop that asks about it. There is ONE clock per token, not one per stream.
type signInEntry struct {
	key   [sha256.Size]byte
	token string    // kept only while the entry exists; never logged
	exp   time.Time // the token's exp: how long an answer about it can matter

	qmu      sync.Mutex
	inflight *signInQuestion

	// guarded by signInChecker.mu
	refs      int // requests that hold the entry (a stream holds one for its whole life)
	subs      map[*signInSub]struct{}
	stop      context.CancelFunc // ends the loop; non-nil while the loop runs
	lastClear time.Time          // the start of the question that brought the last "counts"
	end       string             // the comment line for a stream that opens now; empty = none
	noSecret  time.Time          // the start of the first "no sign-in known" since then; zero = none
}

// signInKey is the key of a token: a hash of its signed part and its decoded signature. One signature can be
// written in several ways that are all valid (the last character holds bits nobody reads); they give one key.
func signInKey(token string) [sha256.Size]byte {
	if i := strings.LastIndexByte(token, '.'); i >= 0 {
		if sig, err := base64.RawURLEncoding.DecodeString(token[i+1:]); err == nil {
			return sha256.Sum256(append([]byte(token[:i+1]), sig...))
		}
	}
	return sha256.Sum256([]byte(token))
}

// signInMemo is what is remembered about one token: its last answer that is not unknown. It holds no token.
type signInMemo struct {
	ans       signInAnswer
	asked     time.Time // the start of the question that brought ans; zero = none yet
	unknownAt time.Time // when an ordinary route last waited in vain; zero after an answer
	exp       time.Time // of the token
}

// no reports whether the memo holds an answer that keeps the token out.
func (m *signInMemo) no() bool {
	return signInRank(m.ans) > 0
}

// usable reports whether the memo is still needed at now: a "counts" for signInGrace, an answer that keeps the
// token out for signInShareFor, as long as anybody may use it again. A question that began before such an answer
// learns of it from record, not from here.
func (m *signInMemo) usable(now time.Time) bool {
	if now.After(m.exp.Add(tokenLeewayForSignIn)) {
		return false
	}
	keep := signInGrace
	if m.no() {
		keep = signInShareFor
	}
	return m.ans.final() || now.Sub(m.asked) <= keep || now.Sub(m.unknownAt) <= signInUnknownFor
}

// tokenLeewayForSignIn is how long after its exp a token is still accepted (jwtutil's leeway), with room.
const tokenLeewayForSignIn = 10 * time.Second

// sweep drops the memos nobody can use any more. c.mu is held.
func (c *signInChecker) sweep(now time.Time) {
	c.lastSweep = now
	for k, m := range c.memos {
		if !m.usable(now) {
			delete(c.memos, k)
		}
	}
}

// signInRank orders the answers by who gives way in a full table: a "counts" (or a token nobody answered
// for) first, then an answer that keeps a token out and can pass, never a final one.
func signInRank(a signInAnswer) int {
	switch {
	case a.final():
		return 2
	case a.kind == signInRefused || a.kind == signInNoSecret || a.kind == signInBlocked:
		return 1
	}
	return 0
}

// oldest finds the memo of the given rank that was used last the longest ago. When there is none, the table
// is not looked through again for signInLookAgain. c.mu is held.
func (c *signInChecker) oldest(rank int, now time.Time) (key [sha256.Size]byte, found bool) {
	if now.Before(c.noneUntil[rank]) {
		return key, false
	}
	var at time.Time
	for k, m := range c.memos {
		if signInRank(m.ans) != rank {
			continue
		}
		last := m.asked
		if m.unknownAt.After(last) {
			last = m.unknownAt
		}
		if !found || last.Before(at) {
			key, at, found = k, last, true
		}
	}
	if !found {
		c.noneUntil[rank] = now.Add(signInLookAgain)
	}
	return key, found
}

// memo returns the memo of key, or a new one with a place in the table for an answer of the given rank.
// From maxMemos on, the oldest "counts" gives way; when there is none, an answer that keeps a token out gets
// a place all the same, up to maxNos. There only a final answer still gets one, that of an answer that can
// pass. nil = no place. c.mu is held.
func (c *signInChecker) memo(key [sha256.Size]byte, exp time.Time, rank int) *signInMemo {
	if m := c.memos[key]; m != nil {
		return m
	}
	now := c.now()
	if every := now.Sub(c.lastSweep); every >= signInSweepEvery || len(c.memos) >= c.maxMemos && every >= signInLookAgain {
		c.sweep(now)
	}
	if len(c.memos) >= c.maxMemos {
		if old, ok := c.oldest(0, now); ok {
			delete(c.memos, old)
		} else if rank == 0 {
			return nil
		} else if len(c.memos) >= c.maxNos {
			old, ok := [sha256.Size]byte{}, false
			if rank == 2 {
				old, ok = c.oldest(1, now)
			}
			if !ok {
				return nil
			}
			delete(c.memos, old)
		}
	}
	m := &signInMemo{exp: exp}
	c.memos[key] = m
	return m
}

// begin starts a question about the token of key.
func (c *signInChecker) begin(key [sha256.Size]byte) *signInQuestion {
	c.mu.Lock()
	defer c.mu.Unlock()
	q := &signInQuestion{started: c.now(), done: make(chan struct{})}
	if c.running[key] == nil {
		c.running[key] = map[*signInQuestion]struct{}{}
	}
	c.running[key][q] = struct{}{}
	return q
}

// record remembers the answer to q, a question about e's token, and returns the answer that holds now: a
// final one whatever came later, else the one whose question began last. An answer that keeps the token out
// is also left with the older questions about it that are still running, so none of them can bring back a
// "counts" or put another answer that can pass in its place, whether there was a place for it in the table or
// not. An ending answer ends the token's streams at once. An unknown answer changes nothing.
func (c *signInChecker) record(e *signInEntry, q *signInQuestion, a signInAnswer) signInAnswer {
	c.mu.Lock()
	defer c.mu.Unlock()
	if delete(c.running[e.key], q); len(c.running[e.key]) == 0 {
		delete(c.running, e.key)
	}
	m := c.memos[e.key]
	if m != nil && m.ans.final() {
		return m.ans
	}
	if a.kind == signInUnknown {
		return a
	}
	if m != nil && !a.final() && m.asked.After(q.started) {
		return m.ans
	}
	if !a.final() && q.newerNo != nil {
		return *q.newerNo
	}
	if a.kind != signInClear {
		for older := range c.running[e.key] {
			if !older.started.After(q.started) {
				no := a
				older.newerNo = &no
			}
		}
	}
	if m = c.memo(e.key, e.exp, signInRank(a)); m != nil {
		m.ans, m.asked, m.unknownAt = a.toKeep(), q.started, time.Time{}
	} else {
		c.notStored.Add(context.Background(), 1)
		if ok, suppressed := c.fullLog.allow(c.now()); ok {
			slogWarnCtx(context.Background(), "sse", "sign-in check: no place to remember an answer; the address is asked each time",
				slog.Int("remembered", len(c.memos)), slog.Int64("suppressed_since_last_log", suppressed))
		}
	}
	if cur := c.entries[e.key]; cur != nil { // the entry in the table may be a later one than e
		e = cur
	}
	e.end = ""
	switch a.kind {
	case signInClear:
		if q.started.After(e.lastClear) {
			e.lastClear, e.noSecret = q.started, time.Time{}
		}
	case signInNoSecret:
		if e.noSecret.IsZero() {
			e.noSecret = q.started
		} else if q.started.Sub(e.noSecret) >= signInAskAgain {
			if n := c.tell(e, "no sign-in found"); n > 0 {
				slogInfo("sse", "streams ended: the sign-in check knows no sign-in of the token's person", slog.Int("streams", n))
			}
		}
	case signInBlocked:
		e.end = "sign-in blocked"
		if n := c.tell(e, e.end); n > 0 {
			slogInfo("sse", "streams ended: the sign-in check says that the token's person is blocked", slog.Int("streams", n))
		}
	case signInRefused:
		e.end = "sign-in ended"
		if n := c.tell(e, e.end); n > 0 {
			slogInfo("sse", "streams ended: the sign-in check refused the token", slog.String("cause", truncate(a.cause, 64)), slog.Int("streams", n))
		}
	}
	return a
}

// tell ends every stream of e that was not told yet, and returns how many. c.mu is held.
func (c *signInChecker) tell(e *signInEntry, reason string) int {
	n := 0
	for sub := range e.subs {
		if sub.told {
			continue
		}
		sub.told = true
		sub.ch <- reason
		n++
	}
	if n > 0 {
		c.ended.Add(context.Background(), int64(n))
	}
	return n
}

// remembered is the answer an ordinary route can use without asking: a final one, one of the last
// signInShareFor (signInUnknownFor when no sign-in is known or the person is blocked), or, for
// signInUnknownFor after somebody waited in vain, what holds without an answer.
func (c *signInChecker) remembered(key [sha256.Size]byte) (signInAnswer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.memos[key]
	if m == nil {
		return signInAnswer{}, false
	}
	now := c.now()
	switch {
	case m.ans.final():
		return m.ans, true
	case (m.ans.kind == signInNoSecret || m.ans.kind == signInBlocked) && now.Sub(m.asked) <= signInUnknownFor:
		return m.ans, true
	case (m.ans.kind == signInClear || m.ans.kind == signInRefused) && now.Sub(m.asked) <= signInShareFor:
		return m.ans, true
	case !m.unknownAt.IsZero() && now.Sub(m.unknownAt) <= signInUnknownFor:
		return withoutAnswer(m, now, signInAnswer{kind: signInUnknown, at: now, why: "asked_just_now"}), true
	}
	return signInAnswer{}, false
}

// withoutAnswer is what an ordinary route does when nobody answers: a "counts" that is at most
// signInGrace old goes on, anything else stays unknown.
func withoutAnswer(m *signInMemo, now time.Time, unknown signInAnswer) signInAnswer {
	if m != nil && m.ans.kind == signInClear && now.Sub(m.asked) <= signInGrace {
		a := m.ans
		a.stale = true
		return a
	}
	return unknown
}

// checkShared is the question of an ordinary route: a remembered answer when it is young enough, else a
// question, shared by everybody who needs one, with one retry, all within signInOrdinaryWait.
func (c *signInChecker) checkShared(ctx context.Context, token string, exp time.Time) signInAnswer {
	key := signInKey(token)
	if a, ok := c.remembered(key); ok {
		return a
	}
	e := c.acquire(token, exp)
	defer c.release(e)
	wctx, cancel := context.WithTimeout(ctx, signInOrdinaryWait)
	defer cancel()
	a := c.fresh(wctx, e, c.now().Add(-signInShareFor), c.semOrdinary)
	if a.kind == signInUnknown {
		select {
		case <-time.After(signInOrdinaryWait / 10):
			a = c.fresh(wctx, e, a.at, c.semOrdinary)
		case <-wctx.Done():
		}
	}
	if a.kind != signInUnknown || ctx.Err() != nil { // ctx: the caller left, which says nothing about the other end
		return a
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	m := c.memo(key, exp, 0)
	if m == nil {
		return a
	}
	if m.ans.final() {
		return m.ans
	}
	m.unknownAt = now
	return withoutAnswer(m, now, a)
}

// acquire returns the entry of token and counts a holder. release must follow.
func (c *signInChecker) acquire(token string, exp time.Time) *signInEntry {
	key := signInKey(token)
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil {
		e = &signInEntry{key: key, token: token, exp: exp, subs: map[*signInSub]struct{}{}}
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
// into "unknown" for the others. A caller waits only as long as its own ctx allows. sem is where the
// question takes its place. The answer is the one that holds (record), not always the one that came.
func (c *signInChecker) fresh(ctx context.Context, e *signInEntry, since time.Time, sem chan struct{}) signInAnswer {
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
				return signInAnswer{kind: signInUnknown, at: c.now(), why: "timeout"}
			}
		}
		q = c.begin(e.key)
		e.inflight = q
		e.qmu.Unlock()
		go func() {
			qctx := context.WithoutCancel(ctx)
			q.ans = c.record(e, q, c.ask(qctx, e.token, sem))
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
		return signInAnswer{kind: signInUnknown, at: c.now(), why: "timeout"}
	}
}

// checkAtOpen is the question asked when a request arrives: always a fresh one (or one that started
// after the request arrived), never an older "clear". Only a final refusal is answered without asking.
// If the first gets no clear answer, ONE retry follows after a short pause, the whole inside one
// question's limit; what is still unknown is a 503 at once.
// The entry is returned held; the caller releases it when the request is over (a refused or
// unknown request releases it at once).
func (c *signInChecker) checkAtOpen(ctx context.Context, token string, exp time.Time) (signInAnswer, *signInEntry) {
	arrived := c.now()
	if a, ok := c.remembered(signInKey(token)); ok && a.final() {
		return a, nil
	}
	e := c.acquire(token, exp)
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	a := c.fresh(ctx, e, arrived, c.sem)
	if a.kind == signInUnknown {
		pause := c.timeout / 10
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > pause {
			select {
			case <-time.After(pause):
				a = c.fresh(ctx, e, c.now(), c.sem)
			case <-ctx.Done():
			}
		}
	}
	if a.kind == signInClear {
		return a, e
	}
	c.release(e)
	return a, nil
}

// signInSub is one open stream's end of the check. ch gets the fixed comment text, once, when the
// stream must end.
type signInSub struct {
	ch   chan string // room for one text
	told bool        // guarded by signInChecker.mu
}

// subscribe registers a stream on the token's entry and starts the token's loop if it is not running.
func (c *signInChecker) subscribe(e *signInEntry) *signInSub {
	sub := &signInSub{ch: make(chan string, 1)}
	c.mu.Lock()
	defer c.mu.Unlock()
	e.subs[sub] = struct{}{}
	// An ending answer that came after this stream's own "counts" ends it at once.
	if e.end != "" {
		c.tell(e, e.end)
		return sub
	}
	if m := c.memos[e.key]; m != nil {
		switch m.ans.kind {
		case signInRefused:
			c.tell(e, "sign-in ended")
			return sub
		case signInBlocked:
			c.tell(e, "sign-in blocked")
			return sub
		}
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

// loop asks about the token while it has streams. An ending answer ends them all at once (record); the
// loop ends them itself when there has been no "counts" for giveUpAfter. It stops when its context is
// cancelled (the last stream left).
func (c *signInChecker) loop(ctx context.Context, e *signInEntry) {
	timer := time.NewTimer(c.nextDelay())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		a := c.fresh(ctx, e, c.now(), c.sem)
		if ctx.Err() != nil {
			return
		}
		next := c.nextDelay()
		if a.kind == signInNoSecret {
			next = signInAskAgain
		}
		if a.kind == signInUnknown {
			next = min(next, signInAskAgain)
			n := 0
			c.mu.Lock()
			if c.now().Sub(e.lastClear) >= c.giveUpAfter {
				n = c.tell(e, "sign-in check unavailable")
			}
			c.mu.Unlock()
			if n > 0 {
				slogWarnCtx(ctx, "sse", "streams ended: the sign-in check gave no clear answer for too long", slog.Int("streams", n))
			}
		}
		timer.Reset(next)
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

// ask sends one question. It takes one of the places in sem, waiting for it no longer than the
// question's own limit.
func (c *signInChecker) ask(ctx context.Context, token string, sem chan struct{}) signInAnswer {
	qctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	unknown := func(why string) signInAnswer {
		c.unknowns.Add(ctx, 1)
		return signInAnswer{kind: signInUnknown, at: c.now(), why: why}
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-qctx.Done():
		return unknown("no_place")
	}
	c.questions.Add(ctx, 1)
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, c.url, nil)
	if err != nil {
		return unknown("no_request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", signInUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		// err's text can repeat the address; it is not logged, and it never holds the token.
		return unknown("no_answer")
	}
	defer resp.Body.Close()
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		// live updates or the cache are off at the other end: nothing was checked, and the body
		// never ends. Nothing is read; the deferred Close ends the connection.
		return unknown("event_stream")
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, signInMaxBody+1))
	if rerr != nil || len(body) > signInMaxBody {
		return unknown("body")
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
	var st struct {
		Details struct {
			Causes []struct {
				Reason string `json:"reason"`
			} `json:"causes"`
		} `json:"details"`
	}
	readable := json.Unmarshal(body, &st) == nil
	if readable && len(st.Details.Causes) == 1 {
		switch only := st.Details.Causes[0].Reason; {
		case status == signInNoSecretStatus && only == signInNoSecretCause:
			return signInAnswer{kind: signInNoSecret, body: append([]byte(nil), body...), challenge: signInChallenge(h), cause: only}
		case status == signInBlockedStatus && only == signInBlockedCause:
			return signInAnswer{kind: signInBlocked, cause: only, body: append([]byte(nil), body...)}
		}
	}
	switch status {
	case http.StatusUnauthorized:
		if !readable || len(st.Details.Causes) == 0 {
			return signInAnswer{kind: signInUnknown, unexpected: signInNoCause, why: "cause"}
		}
		cause := st.Details.Causes[0].Reason
		if cause == "" {
			return signInAnswer{kind: signInUnknown, unexpected: signInNoCause, why: "cause"}
		}
		if len(cause) <= 64 && c.ending[cause] {
			return signInAnswer{kind: signInRefused, body: append([]byte(nil), body...), challenge: signInChallenge(h), cause: cause}
		}
		// A token made out to this proxy: the other end refuses it for itself and says what it knows of
		// the sign-in. The audience is not decided here: validate (auth.go) has accepted it before.
		if cause == causeTokenAudienceMismatch && len(st.Details.Causes) == 1 && saysSignInCurrent(h) {
			return signInAnswer{kind: signInClear}
		}
		return signInAnswer{kind: signInUnknown, unexpected: unexpectedSignInCause(cause), why: "cause"}
	case http.StatusBadRequest:
		if saysSignInCurrent(h) {
			return signInAnswer{kind: signInClear}
		}
		return signInAnswer{kind: signInUnknown, why: "no_header"}
	}
	return signInAnswer{kind: signInUnknown, why: "status"}
}

// signInChallenge is the challenge to pass on with a 401: the other end's, or a fixed one when it has none
// of the known form.
func signInChallenge(h http.Header) string {
	if v := h.Get("WWW-Authenticate"); signInChallengeRe.MatchString(v) {
		return v
	}
	return `Bearer error="invalid_token"`
}

// saysSignInCurrent reports whether the other end says that it has looked and that the token counts.
func saysSignInCurrent(h http.Header) bool {
	v := h.Values(signInCurrentHeader)
	return len(v) == 1 && v[0] == signInCurrentValue
}

// countRefused counts a request refused with a, by route, and logs it at most once a minute per cause.
func (c *signInChecker) countRefused(r *http.Request, a signInAnswer) {
	c.refusals.Add(r.Context(), 1, signInRoute(r))
	th := c.refusedLog[a.cause]
	if th == nil {
		return // cannot be: only a cause of the list, or signInBlockedCause, refuses
	}
	if ok, suppressed := th.allow(c.now()); ok {
		slogInfoCtx(r.Context(), "sse-proxy", "refused: the sign-in check refused the token",
			slog.String("route", r.Pattern), slog.String("cause", truncate(a.cause, 64)), slog.Int64("suppressed_since_last_log", suppressed))
	}
}

// noAnswer writes the 503 for a request nobody could answer for: counted by route, and logged at most
// once a minute.
func (c *signInChecker) noAnswer(w http.ResponseWriter, r *http.Request, a signInAnswer) {
	c.noAnswers.Add(r.Context(), 1, signInRoute(r))
	if ok, suppressed := c.noAnswerLog.allow(c.now()); ok {
		slogWarnCtx(r.Context(), "sse-proxy", "refused: the sign-in check gave no clear answer",
			slog.String("route", r.Pattern), slog.String("why", a.why), slog.Int64("suppressed_since_last_log", suppressed))
	}
	w.Header().Set("Retry-After", "5")
	_ = response.ServiceUnavailable(w, fmt.Errorf("the sign-in check is not answering; try again"))
}

// writeBlocked passes on that the person is blocked: 503 with Retry-After, and the other end's body byte
// for byte (toKeep).
func (a signInAnswer) writeBlocked(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write(a.body)
}

// notFound answers a request whose token belongs to a person without a known sign-in: 503 while the token
// is so new that the other end may not have seen the sign-in yet, else the other end's 401, passed
// on like every refusal. A token without iat is not new. Counted by route and status, and logged at most
// once a minute.
func (c *signInChecker) notFound(w http.ResponseWriter, r *http.Request, a signInAnswer, issued time.Time) {
	status := http.StatusUnauthorized
	if !issued.IsZero() && c.now().Sub(issued) < signInNewToken {
		status = http.StatusServiceUnavailable
	}
	c.noSecrets.Add(r.Context(), 1, metric.WithAttributes(attribute.String("route", r.Pattern), attribute.Int("status", status)))
	if ok, suppressed := c.noSecretLog.allow(c.now()); ok {
		slogWarnCtx(r.Context(), "sse-proxy", "refused: the sign-in check knows no sign-in of the token's person",
			slog.String("route", r.Pattern), slog.Int("status", status), slog.Int64("suppressed_since_last_log", suppressed))
	}
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "5")
		_ = response.ServiceUnavailable(w, fmt.Errorf("the sign-in is not known yet; try again"))
		return
	}
	a.writeRefusal(w)
}

// signInRoute is the route's pattern as a metric attribute: a closed set.
func signInRoute(r *http.Request) metric.MeasurementOption {
	return metric.WithAttributes(attribute.String("route", r.Pattern))
}

// writeRefusal passes an answer that is a 401 on to the caller: 401, the other end's body byte for byte
// (toKeep) and its challenge.
func (a signInAnswer) writeRefusal(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", a.challenge)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write(a.body)
}
