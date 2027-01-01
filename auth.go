// Authentication for the SSE proxy.
//
// The Krateo portal's RESTAction forwards the signed-in user's JWT
// (exportJwt: true) as `Authorization: Bearer <jwt>`. We validate that token
// the SAME way the snowplow service does: stateless RS256 signature
// verification against authn's PUBLIC key, resolved by the token's "kid" from
// authn's JWKS endpoint (GET /.well-known/jwks.json) via the krateo plumbing
// helper github.com/krateo-platformops/plumbing/jwtutil.ValidateWithKeySource.
// authn signs with its RSA private key and publishes the matching public key
// set, so this proxy holds NO shared secret and key rotation needs no redeploy
// here (snowplow internal/handlers/middleware userconfig.go + refreshauth.go
// call the same ValidateWithKeySource). Only RS256 is accepted — a token
// offering HMAC is rejected before the key is consulted, so algorithm confusion
// is impossible.
//
// The JWKS URL is derived from authn's base URL — URL_AUTHN (the identical env
// snowplow reads), joined with /.well-known/jwks.json — or set directly via
// JWT_JWKS_URL.
//
// Verification is MANDATORY BY DESIGN — there is no pass-through / open mode.
// URL_AUTHN carries a cluster-internal default so the JWKS source is always
// built; if it is deliberately blanked (URL_AUTHN and JWT_JWKS_URL both empty)
// the proxy refuses to start rather than serving unauthenticated, so auth can
// never be silently turned off. Point URL_AUTHN/JWT_JWKS_URL at a fake JWKS to
// exercise a local dev harness.
package main

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/krateo-platformops/plumbing/http/response"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

// ---------------------------------------------------------------------------
// Verified caller identity in the request context.
//
// The auth middlewares stash the jwtutil.UserInfo (username + groups) from the
// VERIFIED token into the request context so downstream handlers (the RBAC
// namespace scoper, see rbac.go) can derive the caller's authorization scope.
// Handlers must only ever trust identity coming from this context key — it is
// set exclusively after signature validation.
// ---------------------------------------------------------------------------

type userInfoCtxKey struct{}

// withUserInfo returns a context carrying the verified caller identity.
func withUserInfo(ctx context.Context, u jwtutil.UserInfo) context.Context {
	return context.WithValue(ctx, userInfoCtxKey{}, u)
}

// userInfoFrom extracts the verified caller identity, if any.
func userInfoFrom(ctx context.Context) (jwtutil.UserInfo, bool) {
	u, ok := ctx.Value(userInfoCtxKey{}).(jwtutil.UserInfo)
	return u, ok
}

type tokenExpiryCtxKey struct{}

// withTokenExpiry returns a context carrying the verified token's expiry. The auth middleware sets
// it next to the identity, from the same verified claims, so a request handler can stop serving a
// caller whose token has run out: /notifications ends its stream then (see handleSSE).
func withTokenExpiry(ctx context.Context, exp time.Time) context.Context {
	return context.WithValue(ctx, tokenExpiryCtxKey{}, exp)
}

// tokenExpiryFrom returns the verified token's expiry. ok is false only on a context that did not
// come through requireBearer: the validator refuses a token without exp, and requireBearer sets the
// expiry on every request it lets through. handleSSE refuses such a context rather than serve a
// stream nothing bounds.
func tokenExpiryFrom(ctx context.Context) (time.Time, bool) {
	exp, ok := ctx.Value(tokenExpiryCtxKey{}).(time.Time)
	return exp, ok
}

// authConfig holds the auth-related runtime configuration.
type authConfig struct {
	// keys resolves authn's RSA public keys (by "kid") from authn's JWKS
	// endpoint. Always non-nil in a running proxy — loadAuthConfig fails rather
	// than leave it unset, so verification is never skipped.
	keys jwtutil.KeySource
	// jwksURL is the resolved JWKS document URL, kept for the startup log line.
	jwksURL string
	// sessionCookie is the cookie name every authenticated path reads the token
	// from when no Authorization header is present (matches snowplow's
	// REFRESH_SESSION_COOKIE, default "krateo-session").
	sessionCookie string
	// keyLog rate-limits the warning logged for each 503 (see
	// logKeyUnavailable). Nil uses a process-wide one.
	keyLog *keyUnavailableLog
	// signIn is the optional sign-in check (signin.go). Nil = off: nothing is asked and
	// nothing changes.
	signIn *signInChecker
	// audiences are the names this proxy is called by as the recipient of a token (audience.go).
	// Empty: a token that carries an "aud" is refused.
	audiences []string
	// audienceLog rate-limits the warning for a token meant for another recipient. Nil uses a
	// process-wide one.
	audienceLog *logThrottle
	// audienceRefusals counts those refusals. Nil counts nothing.
	audienceRefusals metric.Int64Counter
}

const (
	// envURLAuthn is authn's base URL; the JWKS document is derived from it as
	// <URL_AUTHN>/.well-known/jwks.json. Identical env to snowplow's URL_AUTHN,
	// so one value configures every verifier.
	envURLAuthn     = "URL_AUTHN"
	defaultURLAuthn = "http://authn.krateo-system.svc.cluster.local:8082"

	// envJWKSURL optionally sets the full JWKS document URL directly, overriding
	// the URL_AUTHN-derived one.
	envJWKSURL = "JWT_JWKS_URL"

	// JWKS cache/refresh/timeout knobs — same env names + defaults as snowplow.
	envJWKSCacheTTL       = "JWT_JWKS_CACHE_TTL"
	envJWKSMinRefresh     = "JWT_JWKS_MIN_REFRESH_INTERVAL"
	envJWKSRequestTimeout = "JWT_JWKS_REQUEST_TIMEOUT"
	defaultJWKSCacheTTL   = 5 * time.Minute
	defaultJWKSMinRefresh = 30 * time.Second
	defaultJWKSTimeout    = 5 * time.Second

	// envSessionCookie / defaultSessionCookie mirror snowplow's RefreshAuth.
	envSessionCookie     = "REFRESH_SESSION_COOKIE"
	defaultSessionCookie = "krateo-session"
)

// loadAuthConfig builds the auth config. Verification is MANDATORY BY DESIGN:
// there is no pass-through / open mode. A JWKS source is always required, so a
// config that cannot resolve one (URL_AUTHN and JWT_JWKS_URL both blank) is a
// fatal misconfiguration surfaced here rather than a silent fail-open. URL_AUTHN
// carries a cluster-internal default, so the resolution only fails if it is
// deliberately blanked.
func loadAuthConfig() (authConfig, error) {
	// Prefer an explicit JWKS URL; otherwise derive it from authn's base URL.
	jwksURL := strings.TrimSpace(getEnv(envJWKSURL, ""))
	if jwksURL == "" {
		if base := strings.TrimSpace(getEnv(envURLAuthn, defaultURLAuthn)); base != "" {
			jwksURL = jwtutil.JWKSURL(base)
		}
	}
	if jwksURL == "" {
		return authConfig{}, fmt.Errorf("no JWKS source: set %s (authn base URL) or %s — token verification is mandatory and cannot be disabled", envURLAuthn, envJWKSURL)
	}
	keys := jwtutil.NewJWKSKeySource(jwksURL,
		jwtutil.WithJWKSCacheTTL(getEnvDuration(envJWKSCacheTTL, defaultJWKSCacheTTL)),
		jwtutil.WithJWKSMinRefreshInterval(getEnvDuration(envJWKSMinRefresh, defaultJWKSMinRefresh)),
		jwtutil.WithJWKSRequestTimeout(getEnvDuration(envJWKSRequestTimeout, defaultJWKSTimeout)))
	audiences, err := parseTokenAudiences(getEnv(envTokenAudience, ""))
	if err != nil {
		return authConfig{}, err
	}
	audienceRefusals, err := newAudienceRefusals(otel.GetMeterProvider().Meter(meterName))
	if err != nil {
		return authConfig{}, err
	}
	cfg := authConfig{
		keys:          keys,
		jwksURL:       jwksURL,
		sessionCookie: getEnv(envSessionCookie, defaultSessionCookie),
		keyLog:        newKeyUnavailableLog(),
		audiences:     audiences,
		audienceLog:   newLogThrottle(time.Minute),

		audienceRefusals: audienceRefusals,
	}
	sc, on, err := loadSignInConfig()
	if err != nil {
		return authConfig{}, err
	}
	if on {
		if cfg.signIn, err = newSignInChecker(sc, nil); err != nil {
			return authConfig{}, err
		}
	}
	return cfg, nil
}

// getEnvDuration reads a time.Duration from the environment, falling back to the
// default when unset or unparseable.
func getEnvDuration(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(getEnv(key, "")); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}

// bearerFromHeader extracts the token from an `Authorization: Bearer <jwt>`
// header. Parsing rule is identical to snowplow (split on the first space into
// two parts; require exactly two and a case-insensitive "bearer" scheme).
func bearerFromHeader(r *http.Request) (string, bool) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return "", false
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") && parts[1] != "" {
		return parts[1], true
	}
	return "", false
}

// tokenFromRequestHeaderOrCookie returns the token from, in order:
//
//	(a) the Authorization: Bearer header, then
//	(b) the session cookie.
//
// This is the snowplow UserConfig/RefreshAuth convention (header first so curl
// and non-browser clients work, cookie second for the browser).
func (a authConfig) tokenFromRequestHeaderOrCookie(r *http.Request) (string, bool) {
	if tok, ok := bearerFromHeader(r); ok {
		return tok, true
	}
	if a.sessionCookie != "" {
		if ck, err := r.Cookie(a.sessionCookie); err == nil && ck.Value != "" {
			return ck.Value, true
		}
	}
	return "", false
}

// validate verifies the token exactly as snowplow does: stateless RS256
// signature verification, resolving authn's public key by the token's "kid"
// through the JWKS key source (exp required and enforced with a 5s leeway; iss not checked).
// A token without "aud" is accepted; one with an "aud" only when it lists one of a.audiences
// (audience.go), else the error is jwtutil.ErrAudienceMismatch. It is the only place that reads a
// token (TestAudience_OnePlaceReadsTokens).
// The returned UserInfo carries the username + groups from the verified claims,
// and kid is the "kid" the token asked the key source for ("" when the token
// has none, or was refused before a key was looked up).
func (a authConfig) validate(token string) (claims jwtutil.KrateoClaims, kid string, err error) {
	rec := &kidRecorder{inner: a.keys}
	claims, err = jwtutil.ValidateClaimsWithKeySource(rec, token, jwtutil.WithAudience(a.audiences...))
	return claims, rec.kid, err
}

// kidRecorder passes key lookups through to the real key source and keeps the
// kid asked for, so a 503 can name it without this proxy parsing the token
// itself. One is made per validation, so it needs no lock.
type kidRecorder struct {
	inner jwtutil.KeySource
	kid   string
}

func (k *kidRecorder) PublicKey(kid string) (*rsa.PublicKey, error) {
	k.kid = kid
	return k.inner.PublicKey(kid)
}

// writeAuthError maps a validation failure to the right status. A token fault
// (expired/invalid) is 401. An inability to obtain authn's key (JWKS
// unreachable / unknown kid) is a transient 503 that says nothing about the
// token — mirroring snowplow, so an authn outage does not masquerade as a bad
// credential. Its text is fixed: the cause can repeat what the key address said, and is in
// the log only (logKeyUnavailable). A token meant for another recipient is a 401 with a cause of its own
// (refuseAudience); its error also matches ErrTokenInvalid, so it is looked at before that.
func (a authConfig) writeAuthError(w http.ResponseWriter, r *http.Request, kid string, err error) {
	if errors.Is(err, jwtutil.ErrKeyUnavailable) {
		a.logKeyUnavailable(r, kid, err)
		_ = response.ServiceUnavailable(w, jwtutil.ErrKeyUnavailable)
		return
	}
	if errors.Is(err, jwtutil.ErrAudienceMismatch) {
		a.refuseAudience(w, r)
		return
	}
	_ = response.Unauthorized(w, err)
}

// Reasons a token's signing key was unavailable, as logged.
const (
	// keyReasonUnknownKid: the key set was fetched (or could not be refetched
	// yet) and holds no key for the token's kid, or the token has no kid and
	// the set holds more than one key. Usually a token signed by another authn,
	// or authn rotated its key and the set has not caught up.
	keyReasonUnknownKid = "unknown_kid"
	// keyReasonJWKSUnavailable: the key set could not be fetched or read
	// (authn unreachable, a non-200, a malformed or empty document).
	keyReasonJWKSUnavailable = "jwks_unavailable"
)

// keyUnavailableReason tells an unknown kid from a key set that could not be
// fetched. plumbing's jwtutil exports one sentinel for both, so this reads the
// cause it wraps; anything it does not recognise as an unknown kid counts as
// the key set being unavailable, the case that needs an operator.
func keyUnavailableReason(err error) string {
	msg := err.Error()
	if strings.Contains(msg, "holds no key for kid") || strings.Contains(msg, "token has no kid to select one") {
		return keyReasonUnknownKid
	}
	return keyReasonJWKSUnavailable
}

// keyUnavailableLog holds one throttle per reason, so a JWKS outage that
// answers every request with 503 is logged once a minute with a count, and an
// unknown kid does not hide a fetch failure (or the reverse).
type keyUnavailableLog struct {
	byReason map[string]*logThrottle
}

func newKeyUnavailableLog() *keyUnavailableLog {
	return &keyUnavailableLog{byReason: map[string]*logThrottle{
		keyReasonUnknownKid:      newLogThrottle(time.Minute),
		keyReasonJWKSUnavailable: newLogThrottle(time.Minute),
	}}
}

// defaultKeyUnavailableLog serves an authConfig built without one (tests that
// do not look at the log).
var defaultKeyUnavailableLog = newKeyUnavailableLog()

// maxLoggedKidLen caps the kid on the log line: it comes from the token header,
// which the caller controls.
const maxLoggedKidLen = 64

// maxLoggedErrLen caps the cause on the log line, which repeats the kid.
const maxLoggedErrLen = 512

// logKeyUnavailable writes the WARN for a 503: the reason, the kid and the
// cause (the JWKS URL and, for an unknown kid, the kid; plumbing's messages
// carry no token material). It NEVER logs the token, nor anything derived from
// it but the kid.
func (a authConfig) logKeyUnavailable(r *http.Request, kid string, err error) {
	kl := a.keyLog
	if kl == nil {
		kl = defaultKeyUnavailableLog
	}
	reason := keyUnavailableReason(err)
	ok, suppressed := kl.byReason[reason].allow(time.Now())
	if !ok {
		return
	}
	slogWarnCtx(r.Context(), "sse-proxy", "token signing key unavailable; answered 503",
		slog.String("reason", reason),
		slog.String("kid", truncate(kid, maxLoggedKidLen)),
		slog.String("route", r.Pattern),
		slog.String("error", truncate(err.Error(), maxLoggedErrLen)),
		slog.Int64("suppressed_since_last_log", suppressed),
	)
}

// queryTokenParam returns the name of a query parameter that could carry a token, or
// "" if there is none. No endpoint uses these names for anything else.
//
// It reads the raw query, not r.URL.Query(): that drops a pair it can't parse, such as
// access_token=JWT;x=1, and matches names by exact case, so a token in the URL would get
// a 200 and go unnoticed.
func queryTokenParam(r *http.Request) string {
	pairs := strings.FieldsFunc(r.URL.RawQuery, func(c rune) bool { return c == '&' || c == ';' })
	for _, pair := range pairs {
		name, _, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		if name = strings.ToLower(name); name == "access_token" || name == "token" {
			return name
		}
	}
	return ""
}

// requireBearer wraps a handler with Authorization: Bearer (or cookie) validation,
// for every endpoint except /health. Verification is mandatory: there is no
// pass-through.
//
// A request with a token in the query string is refused even when it also carries
// valid credentials, because a URL reaches access logs and spans and a client that
// got a 200 would never stop sending it. The warning records the parameter, the route
// and the User-Agent, never the value, so operators can find a stale client. Route is
// the registered pattern, so a caller can't choose what it logs, and User-Agent is cut.
func (a authConfig) requireBearer(next http.HandlerFunc) http.HandlerFunc {
	return a.bearer(next, false)
}

// requireBearerStream is requireBearer for the routes that keep a stream open: the sign-in check
// (signin.go) is asked anew when the stream opens, and again while it is open. Every other route uses an
// answer of the last few seconds. With no address configured the two are the same.
func (a authConfig) requireBearerStream(next http.HandlerFunc) http.HandlerFunc {
	return a.bearer(next, true)
}

func (a authConfig) bearer(next http.HandlerFunc, stream bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if param := queryTokenParam(r); param != "" {
			slogWarnCtx(r.Context(), "sse-proxy", "refused a token in the query string",
				slog.String("param", param), slog.String("route", r.Pattern), slog.String("user_agent", truncate(r.UserAgent(), 120)))
			_ = response.Unauthorized(w, fmt.Errorf("a token in the query string is not accepted: use the Authorization header"))
			return
		}
		token, ok := a.tokenFromRequestHeaderOrCookie(r)
		if !ok {
			// Do not echo any token material in the error.
			_ = response.Unauthorized(w, fmt.Errorf("missing or malformed Authorization header, and no session cookie"))
			return
		}
		claims, kid, err := a.validate(token)
		if err != nil {
			// 401 for a token fault, 503 for an unavailable key — both carry no
			// token material.
			a.writeAuthError(w, r, kid, err)
			return
		}
		// plumbing refuses a token without exp, so ExpiresAt is set here. Checked anyway, and
		// refused, because the expiry bounds every stream: if a later plumbing let such a token
		// through, a stream that nothing ends is worse than a 401.
		if claims.ExpiresAt == nil {
			_ = response.Unauthorized(w, jwtutil.ErrTokenInvalid)
			return
		}
		// The optional sign-in check (signin.go), on EVERY route that takes a token: the person's token is
		// shown to the configured address. One that no longer counts is refused with that address's own
		// body, and so is one of a blocked person or of a person without a known sign-in (notFound); no clear
		// answer is a 503.
		var watch *signInWatch
		if a.signIn != nil {
			var ans signInAnswer
			var entry *signInEntry
			if stream {
				ans, entry = a.signIn.checkAtOpen(r.Context(), token, claims.ExpiresAt.Time)
			} else {
				ans = a.signIn.checkShared(r.Context(), token, claims.ExpiresAt.Time)
			}
			switch ans.kind {
			case signInClear:
				if ans.stale {
					a.signIn.stales.Add(r.Context(), 1, signInRoute(r))
				}
			case signInRefused, signInBlocked:
				a.signIn.countRefused(r, ans)
				if ans.kind == signInBlocked {
					ans.writeBlocked(w)
					return
				}
				ans.writeRefusal(w)
				return
			case signInNoSecret:
				var issued time.Time
				if claims.IssuedAt != nil {
					issued = claims.IssuedAt.Time
				}
				a.signIn.notFound(w, r, ans, issued)
				return
			default:
				if callerGone(r) { // nobody waits for the answer: not a sign-in check without one
					answerCallerGone(w, r, "sse-proxy", nil)
					return
				}
				a.signIn.noAnswer(w, r, ans)
				return
			}
			if entry != nil {
				watch = &signInWatch{checker: a.signIn, entry: entry}
				defer a.signIn.release(entry)
			}
		}
		ctx := withUserInfo(r.Context(), claims.UserInfo)
		ctx = withTokenExpiry(ctx, claims.ExpiresAt.Time)
		if watch != nil {
			ctx = withSignInWatch(ctx, watch)
		}
		next(w, r.WithContext(ctx))
	}
}

// logStatus prints a one-line summary of the auth posture at startup, without
// ever printing key material.
func (a authConfig) logStatus() {
	slogInfo("sse-proxy", "auth ENFORCED (RS256/JWKS, mandatory); token via Authorization header or cookie",
		slog.String("jwks_url", a.jwksURL),
		slog.String("session_cookie", a.sessionCookie),
		slog.Int("token_audiences", len(a.audiences)),
	)
}
