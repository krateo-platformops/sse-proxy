package main

// A token issued for another recipient is refused on every route, from the header and from the
// cookie, before anything else happens. A token without "aud", which every sign-in token is, is
// accepted as before.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const (
	ownAudience     = "sse-own-name.test-ns"
	secondAudience  = "sse-second-name.test-ns"
	foreignAudience = "another-service.other-ns"

	// audienceRefusedBody is the whole 401 body: it names no audience and no person.
	audienceRefusedBody = `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"token is invalid: token is for another audience","reason":"Unauthorized","details":{"causes":[{"reason":"TokenAudienceMismatch","message":"the bearer token was issued for another recipient; this is a configuration fault, not a login problem"}]},"code":401}` + "\n"

	audienceLogMsg = "refused: the token was issued for another recipient"
)

// noAud leaves the claim out; a nil aud is a JSON null.
type noAud struct{}

// signAud signs a token of alice whose "aud" is exactly the JSON of aud. It is built by hand because
// a JWT library writes only a valid "aud".
func signAud(t *testing.T, aud any, dur time.Duration) string {
	t.Helper()
	claims := map[string]any{"username": "alice", "groups": []string{"devs"}, "sub": "alice", "exp": time.Now().Add(dur).Unix()}
	if _, leaveOut := aud.(noAud); !leaveOut {
		claims["aud"] = aud
	}
	return signTheseClaims(t, claims)
}

// signTheseClaims signs exactly these claims.
func signTheseClaims(t *testing.T, claims map[string]any) string {
	t.Helper()
	head, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": testKeyID})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(body)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, testPrivateKey, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func audienceAuth(names ...string) authConfig {
	a := testAuthConfig()
	a.audiences = names
	a.audienceLog = newLogThrottle(time.Minute)
	return a
}

type audienceAnswer int

const (
	accepted audienceAnswer = iota
	mismatch                // 401 with the cause TokenAudienceMismatch
	invalid                 // 401 of an invalid token, no cause
)

var audienceCases = []struct {
	name string
	aud  any
	want audienceAnswer
}{
	{"no-aud", noAud{}, accepted},
	{"null", nil, accepted},
	{"own-string", ownAudience, accepted},
	{"own-list", []string{ownAudience}, accepted},
	{"second-own-name", secondAudience, accepted},
	{"list-with-own", []string{foreignAudience, ownAudience}, accepted},
	{"foreign-string", foreignAudience, mismatch},
	{"foreign-list", []string{foreignAudience}, mismatch},
	{"list-without-own", []string{foreignAudience, "a-third.other-ns"}, mismatch},
	{"other-case", strings.ToUpper(ownAudience), mismatch},
	{"longer-name", ownAudience + ".svc", mismatch},
	{"both-names-in-one-string", ownAudience + "," + secondAudience, mismatch},
	{"empty-string", "", mismatch},
	{"list-of-empty-string", []string{""}, mismatch},
	{"empty-list", []string{}, mismatch},
	{"number", 7, invalid},
	{"boolean", true, invalid},
	{"object", map[string]any{"name": ownAudience}, invalid},
	{"list-with-a-number", []any{ownAudience, 7}, invalid},
}

// carriers are the two places a token is taken from.
var carriers = map[string]func(*http.Request, string){
	"header": func(r *http.Request, tok string) { r.Header.Set("Authorization", "Bearer "+tok) },
	"cookie": func(r *http.Request, tok string) {
		r.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: tok})
	},
}

// The routes come from the table buildMux fills, so a new route is in this test without a change
// here.
func TestAudience_EveryRouteHeaderAndCookie(t *testing.T) {
	auth := audienceAuth(ownAudience, secondAudience)
	client := &http.Client{Transport: emptyJSONTransport{}}
	_, routes := buildMux(config{}, auth, newHub(), client, nil, nil)
	router := newRouter(config{}, auth, newHub(), client, nil, nil)
	checked := 0
	for _, route := range routes {
		if !route.authenticated {
			if route.pattern != "/health" {
				t.Errorf("%s takes no token: only /health may be open", route.pattern)
			}
			continue
		}
		checked++
		path := route.pattern
		if strings.HasSuffix(path, "/") {
			path += "some-composition"
		}
		for carrier, put := range carriers {
			for _, tc := range audienceCases {
				t.Run(strings.Trim(route.pattern, "/")+strings.Repeat("-subtree", strings.Count(route.pattern[1:], "/"))+"/"+carrier+"/"+tc.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
					defer cancel()
					r := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
					put(r, signAud(t, tc.aud, time.Hour))
					w := httptest.NewRecorder()
					router.ServeHTTP(w, r)
					switch tc.want {
					case accepted:
						// What the handler then answers is not the point (/audit is 503 here, no scoper).
						if w.Code == http.StatusUnauthorized {
							t.Fatalf("status = 401, want the token accepted (body=%s)", w.Body.String())
						}
					case mismatch:
						if w.Code != http.StatusUnauthorized || w.Body.String() != audienceRefusedBody {
							t.Fatalf("status = %d, body = %q; want 401 with %q", w.Code, w.Body.String(), audienceRefusedBody)
						}
						if got := w.Header().Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` {
							t.Fatalf("challenge = %q", got)
						}
					case invalid:
						if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), causeTokenAudienceMismatch) {
							t.Fatalf("status = %d, body = %q; want the 401 of an invalid token", w.Code, w.Body.String())
						}
					}
				})
			}
		}
	}
	if checked < 5 {
		t.Fatalf("%d routes checked, want at least 5: the table is not what this test thinks it is", checked)
	}
}

// Without a name no token that carries an "aud" is meant for this proxy; a sign-in token still gets in.
func TestAudience_NoNameConfiguredRefusesEveryAud(t *testing.T) {
	a := audienceAuth()
	for _, aud := range []any{ownAudience, foreignAudience, []string{ownAudience, foreignAudience}, "", []string{}} {
		if w := serveWithToken(a, signAud(t, aud, time.Hour)); w.Code != http.StatusUnauthorized || w.Body.String() != audienceRefusedBody {
			t.Errorf("aud %v: status = %d, body = %q; want the audience refusal", aud, w.Code, w.Body.String())
		}
	}
	if w := serveWithToken(a, signAud(t, noAud{}, time.Hour)); w.Code != http.StatusOK {
		t.Errorf("no aud: status = %d, want 200", w.Code)
	}
}

// No stream is opened with a token for another recipient, and the token is not shown to the address
// of the sign-in check. The control is the same stream with a token for this proxy: it opens and
// stays open.
func TestAudience_Stream(t *testing.T) {
	f := newFakeSignIn(t, "clear")
	a := audienceAuth(ownAudience)
	a.signIn = testSignInChecker(t, f, time.Second, time.Minute, 2*time.Second, 8)
	router := signInRouter(a)

	for carrier, put := range carriers {
		t.Run(carrier, func(t *testing.T) {
			before := f.requests.Load()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := httptest.NewRequest(http.MethodGet, "/notifications", nil).WithContext(ctx)
			put(r, signAud(t, foreignAudience, time.Hour))
			w, done := serveStream(router, r)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				cancel()
				<-done
				t.Fatalf("a stream is open with a token for another recipient: body=%q", w.String())
			}
			if w.code != http.StatusUnauthorized || w.String() != audienceRefusedBody {
				t.Fatalf("status = %d, body = %q; want the audience refusal", w.code, w.String())
			}
			if n := f.requests.Load() - before; n != 0 {
				t.Fatalf("the sign-in check was asked %d times about a token that was refused here", n)
			}

			r = httptest.NewRequest(http.MethodGet, "/notifications", nil).WithContext(ctx)
			put(r, signAud(t, ownAudience, time.Hour))
			w, done = serveStream(router, r)
			waitFor(t, "the control stream to open", 2*time.Second, func() bool { return strings.HasPrefix(w.String(), ": connected\n\n") })
			select {
			case <-done:
				t.Fatalf("control: the stream ended on its own: body=%q", w.String())
			case <-time.After(300 * time.Millisecond):
			}
			cancel()
			<-done
		})
	}
}

// A refusal is logged once a minute with the number held back, and with nothing from the token.
func TestAudience_RefusalLog(t *testing.T) {
	logs := captureLogs(t)
	a := audienceAuth(ownAudience)
	router := newRouter(config{}, a, newHub(), &http.Client{Transport: emptyJSONTransport{}}, nil, nil)
	tok := signAud(t, []string{foreignAudience, "a-third.other-ns"}, time.Hour)
	send := func() {
		r := httptest.NewRequest(http.MethodGet, "/events", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		if w := serveOnce(router, r); w.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", w.Code)
		}
	}
	lines := func() (out []map[string]any) {
		for _, l := range logs.records(t) {
			if l["msg"] == audienceLogMsg {
				out = append(out, l)
			}
		}
		return out
	}
	for range 3 {
		send()
	}
	got := lines()
	if len(got) != 1 {
		t.Fatalf("%d lines for three refusals in a minute, want 1:\n%s", len(got), logs)
	}
	if l := got[0]; l["level"] != "WARN" || l["route"] != "/events" || l["reason"] != "audience_mismatch" {
		t.Fatalf("unexpected line: %v", l)
	}
	a.audienceLog.last = time.Now().Add(-2 * time.Minute) // the minute is over
	send()
	if got = lines(); len(got) != 2 || got[1]["suppressed_since_last_log"] != float64(2) {
		t.Fatalf("want a second line that counts the two held back, got: %v", got)
	}
	assertNoToken(t, logs, tok)
	for _, secret := range []string{foreignAudience, "a-third", ownAudience, "alice", "devs"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}

func TestAudience_Configuration(t *testing.T) {
	for raw, want := range map[string][]string{
		"":                                  nil,
		" , ,":                              nil,
		ownAudience:                         {ownAudience},
		" " + ownAudience + " ,b.c, ,":      {ownAudience, "b.c"},
		"https://service.example.com/a,b.c": {"https://service.example.com/a", "b.c"},
	} {
		t.Setenv(envTokenAudience, raw)
		cfg, err := loadAuthConfig()
		if err != nil || !reflect.DeepEqual(cfg.audiences, want) {
			t.Errorf("%q: audiences = %q, err = %v; want %q", raw, cfg.audiences, err, want)
		}
	}
	t.Setenv(envTokenAudience, "good.name,two words")
	if _, err := loadAuthConfig(); err == nil || strings.Contains(err.Error(), "two words") || !strings.Contains(err.Error(), envTokenAudience) {
		t.Errorf("a name with whitespace inside: err = %v; want an error that names the variable and not the value", err)
	}
}

// The names of a platform, <service>.<namespace>: only this proxy's own is accepted, on its own or
// beside another one; the same service name in another namespace is another service. A further name in
// the list lets in every token issued for that service.
func TestAudience_NamesOfAPlatform(t *testing.T) {
	const own, snowplow, gateway, sameNameElsewhere = "krateo-sse-proxy.krateo-system", "snowplow.krateo-system", "krateo-agent-gateway.krateo-system", "krateo-sse-proxy.other-ns"
	for _, tc := range []struct {
		name       string
		configured []string
		aud        any
		accepted   bool
	}{
		{"own", []string{own}, own, true},
		{"own-and-snowplow-in-aud", []string{own}, []string{snowplow, own}, true},
		{"snowplow", []string{own}, snowplow, false},
		{"gateway", []string{own}, gateway, false},
		{"same-name-in-another-namespace", []string{own}, sameNameElsewhere, false},
		{"snowplow-configured", []string{own, snowplow}, snowplow, true},
		{"gateway-with-snowplow-configured", []string{own, snowplow}, gateway, false},
	} {
		router := newRouter(config{}, audienceAuth(tc.configured...), newHub(), &http.Client{Transport: emptyJSONTransport{}}, nil, nil)
		for _, path := range []string{"/events", "/notifications", "/notifications/some-composition"} {
			t.Run(tc.name+path, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
				defer cancel()
				r := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
				r.Header.Set("Authorization", "Bearer "+signAud(t, tc.aud, time.Hour))
				w := serveOnce(router, r)
				if tc.accepted && w.Code == http.StatusUnauthorized {
					t.Fatalf("status = 401, want the token accepted (body=%s)", w.Body.String())
				}
				if !tc.accepted && (w.Code != http.StatusUnauthorized || w.Body.String() != audienceRefusedBody) {
					t.Fatalf("status = %d, body = %q; want the audience refusal", w.Code, w.Body.String())
				}
			})
		}
	}
}

// Every refusal is counted, also the ones the log holds back, under one fixed reason and nothing else.
// A token that is refused for another cause is not counted.
func TestAudience_RefusalCounter(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { _ = provider.Shutdown(context.Background()) }()
	a := audienceAuth(ownAudience)
	var err error
	if a.audienceRefusals, err = newAudienceRefusals(provider.Meter("test")); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{signAud(t, foreignAudience, time.Hour), signAud(t, "", time.Hour), signAud(t, foreignAudience, time.Hour), "not.a.jwt", mintExpired(t)} {
		if w := serveWithToken(a, tok); w.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", w.Code)
		}
	}
	var got metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.ScopeMetrics) != 1 || len(got.ScopeMetrics[0].Metrics) != 1 {
		t.Fatalf("want one metric, got %+v", got.ScopeMetrics)
	}
	m := got.ScopeMetrics[0].Metrics[0]
	sum, ok := m.Data.(metricdata.Sum[int64])
	if !ok || m.Name != "sse_proxy_token_refusals_total" || len(sum.DataPoints) != 1 {
		t.Fatalf("want one series of sse_proxy_token_refusals_total, got %+v", m)
	}
	p := sum.DataPoints[0]
	if reason, _ := p.Attributes.Value("reason"); p.Value != 3 || p.Attributes.Len() != 1 || reason.AsString() != "audience_mismatch" {
		t.Fatalf("value = %d, attributes = %v; want 3 with only reason=audience_mismatch", p.Value, p.Attributes)
	}
}

// The variable reaches the check: a configuration read from the environment, with authn's key set
// behind its address, accepts a token for this proxy and refuses one for another recipient.
func TestAudience_FromTheEnvironmentToTheRoute(t *testing.T) {
	t.Setenv(envJWKSURL, jwksServer(t, testKeyID).URL)
	t.Setenv(envTokenAudience, ownAudience+","+secondAudience)
	auth, err := loadAuthConfig()
	if err != nil {
		t.Fatal(err)
	}
	router := newRouter(config{}, auth, newHub(), &http.Client{Transport: emptyJSONTransport{}}, nil, nil)
	for _, tc := range []struct {
		aud  any
		want int
	}{{noAud{}, http.StatusOK}, {ownAudience, http.StatusOK}, {secondAudience, http.StatusOK}, {foreignAudience, http.StatusUnauthorized}} {
		r := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
		r.Header.Set("Authorization", "Bearer "+signAud(t, tc.aud, time.Hour))
		if w := serveOnce(router, r); w.Code != tc.want {
			t.Errorf("aud %v: status = %d, want %d (body=%s)", tc.aud, w.Code, tc.want, w.Body.String())
		}
	}
	if auth.audienceRefusals == nil {
		t.Error("the configuration has no counter for refusals")
	}

	// The program alone, without the setting, accepts no audience at all.
	t.Setenv(envTokenAudience, "")
	if auth, err = loadAuthConfig(); err != nil {
		t.Fatal(err)
	}
	if w := serveWithToken(auth, signAud(t, "krateo-sse-proxy.krateo-system", time.Hour)); w.Code != http.StatusUnauthorized {
		t.Errorf("without the setting: status = %d, want 401", w.Code)
	}
}

// Tokens are read in one place, authConfig.validate, and the audience is checked there: no other
// non-test code calls a jwtutil function that reads a token, or imports a JWT library.
func TestAudience_OnePlaceReadsTokens(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	reads := map[string]bool{"Validate": true, "ValidateWithKeySource": true, "ValidateClaimsWithKeySource": true, "ExtractUserInfo": true}
	var places []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if strings.Contains(imp.Path.Value, "golang-jwt") {
				t.Errorf("%s imports a JWT library: read tokens through authConfig.validate", file)
			}
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "jwtutil" || !reads[sel.Sel.Name] {
					return true
				}
				places = append(places, file+":"+fn.Name.Name)
				withAudience := false
				for _, arg := range call.Args {
					if c, ok := arg.(*ast.CallExpr); ok {
						if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "WithAudience" {
							withAudience = true
						}
					}
				}
				if !withAudience {
					t.Errorf("%s:%s reads a token without jwtutil.WithAudience", file, fn.Name.Name)
				}
				return true
			})
		}
	}
	if !reflect.DeepEqual(places, []string{"auth.go:validate"}) {
		t.Errorf("tokens are read in %v, want only auth.go:validate", places)
	}
}
