package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/plumbing/jwtutil"
)

// authn now signs RS256, so tests mint tokens with an RSA private key and verify
// them against the matching public key via an in-memory StaticKeySource (the
// same adapter plumbing exposes for the JWKS-less form) — no mock JWKS server
// needed. testKeyID is the "kid" stamped in every minted token's header.
const testKeyID = "test-kid"

var testPrivateKey = mustGenerateRSAKey()

func mustGenerateRSAKey() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic("generating RSA test key: " + err.Error())
	}
	return k
}

// testAuthConfig builds an authConfig whose key source trusts testPrivateKey's
// public key for every kid (StaticKeySource) — the enabled/enforcing state.
func testAuthConfig() authConfig {
	return authConfig{
		keys:          jwtutil.NewStaticKeySource(&testPrivateKey.PublicKey),
		jwksURL:       "static://test",
		sessionCookie: defaultSessionCookie,
	}
}

// mint creates a token exactly as authn does (jwtutil.CreateToken, RS256, same
// KrateoClaims). dur must be positive: CreateToken refuses anything else, so an expired token
// comes from mintExpired and one without exp from signClaims.
func mint(t *testing.T, dur time.Duration) string {
	t.Helper()
	tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{
		Username:   "alice",
		Groups:     []string{"devs"},
		Duration:   dur,
		KeyID:      testKeyID,
		PrivateKey: testPrivateKey,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	return tok
}

// signClaims signs RS256 with testPrivateKey, with the same kid and identity as mint, and with
// exactly the exp given: nil leaves the claim out, which CreateToken cannot do. It is how a test
// makes a token authn would never issue.
func signClaims(t *testing.T, exp *time.Time) string {
	t.Helper()
	rc := jwt.RegisteredClaims{Subject: "alice"}
	if exp != nil {
		rc.ExpiresAt = jwt.NewNumericDate(*exp)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwtutil.KrateoClaims{
		UserInfo:         jwtutil.UserInfo{Username: "alice", Groups: []string{"devs"}},
		RegisteredClaims: rc,
	})
	tok.Header["kid"] = testKeyID
	s, err := tok.SignedString(testPrivateKey)
	if err != nil {
		t.Fatalf("signing the test token: %v", err)
	}
	return s
}

// mintExpired is a correctly signed token whose exp passed an hour ago, well outside the validator's
// leeway.
func mintExpired(t *testing.T) string {
	t.Helper()
	past := time.Now().Add(-time.Hour)
	return signClaims(t, &past)
}

func okHandler(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

func TestRequireBearer_Enabled(t *testing.T) {
	a := testAuthConfig()
	h := a.requireBearer(okHandler)

	cases := []struct {
		name       string
		setup      func(r *http.Request)
		wantStatus int
	}{
		{
			name:       "valid token via header",
			setup:      func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+mint(t, time.Hour)) },
			wantStatus: http.StatusOK,
		},
		{
			name: "valid token via cookie",
			setup: func(r *http.Request) {
				r.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: mint(t, time.Hour)})
			},
			wantStatus: http.StatusOK,
		},
		{
			name:       "missing header",
			setup:      func(r *http.Request) {},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "expired token",
			setup:      func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+mintExpired(t)) },
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "garbage token",
			setup:      func(r *http.Request) { r.Header.Set("Authorization", "Bearer not.a.jwt") },
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "token signed with a different key",
			setup: func(r *http.Request) {
				otherKey := mustGenerateRSAKey()
				other, _ := jwtutil.CreateToken(jwtutil.CreateTokenOptions{
					Username: "x", Duration: time.Hour, KeyID: testKeyID, PrivateKey: otherKey,
				})
				r.Header.Set("Authorization", "Bearer "+other)
			},
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/events", nil)
			tc.setup(r)
			w := httptest.NewRecorder()
			h(w, r)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", w.Code, tc.wantStatus, w.Body.String())
			}
		})
	}
}

// A correctly signed token without exp never expires, so it is refused with 401 on every
// protected route (plumbing jwtutil requires exp since v1.143.0). The control in the same test is the
// same token, signed by the same key with the same claims, but with a future exp: it gets past the
// bearer check, so the 401 is the missing exp and not the key, the kid, the route or the identity.
func TestRouter_TokenWithoutExpIsRefused(t *testing.T) {
	router := newRouter(config{}, testAuthConfig(), newHub(), &http.Client{Transport: emptyJSONTransport{}}, nil, nil)
	future := time.Now().Add(time.Hour)
	noExp := signClaims(t, nil)
	withExp := signClaims(t, &future)

	for _, route := range protectedRoutes {
		t.Run(route, func(t *testing.T) {
			serve := func(token string) *httptest.ResponseRecorder {
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				defer cancel()
				r := httptest.NewRequest(http.MethodGet, route, nil).WithContext(ctx)
				r.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				return w
			}

			if w := serve(noExp); w.Code != http.StatusUnauthorized {
				t.Fatalf("token without exp: status = %d, want 401 (body=%s)", w.Code, w.Body.String())
			}
			// Control. Only 401 means the bearer check stopped it; what the handler then answers
			// (/audit is 503 here, no scoper) is not the point.
			if w := serve(withExp); w.Code == http.StatusUnauthorized {
				t.Fatalf("control, same token with a future exp: status = 401, the bearer check refused it (body=%s)", w.Body.String())
			}
		})
	}
}

// The refusal comes from the validator itself, not from the guard in requireBearer: validate answers
// ErrTokenInvalid for a token without exp, which writeAuthError maps to 401 (and not to the 503 of
// an unavailable key). Pinning it here is what tells a later plumbing that stops requiring exp apart
// from a regression in this proxy.
func TestValidate_RefusesATokenWithoutExp(t *testing.T) {
	a := testAuthConfig()
	if _, _, err := a.validate(signClaims(t, nil)); !errors.Is(err, jwtutil.ErrTokenInvalid) || errors.Is(err, jwtutil.ErrKeyUnavailable) {
		t.Fatalf("validate(token without exp) = %v, want ErrTokenInvalid and not ErrKeyUnavailable", err)
	}
	future := time.Now().Add(time.Hour)
	if claims, _, err := a.validate(signClaims(t, &future)); err != nil || claims.ExpiresAt == nil {
		t.Fatalf("control: validate(token with a future exp) = %v, ExpiresAt=%v; want it accepted with an expiry", err, claims.ExpiresAt)
	}
}

// The same through requireBearer alone, for the cookie path, with the handler never reached.
func TestRequireBearer_RefusesATokenWithoutExp(t *testing.T) {
	reached := false
	h := testAuthConfig().requireBearer(func(w http.ResponseWriter, _ *http.Request) { reached = true; w.WriteHeader(http.StatusOK) })

	r := httptest.NewRequest(http.MethodGet, "/events", nil)
	r.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: signClaims(t, nil)})
	w := httptest.NewRecorder()
	h(w, r)
	if w.Code != http.StatusUnauthorized || reached {
		t.Fatalf("status = %d, handler reached = %v; want 401 and not reached", w.Code, reached)
	}
}

// The signing algorithms the bearer check accepts, through the real router. The expectations are
// what plumbing's validator does, and the openapi.go bearerAuth description says the same: when
// plumbing narrows the accepted algorithms, this table, that sentence and go.mod change together.
// A refused algorithm is 401 (a token fault), never 503.
func TestRouter_AcceptedSigningAlgorithms(t *testing.T) {
	router := newRouter(config{}, testAuthConfig(), newHub(), &http.Client{Transport: emptyJSONTransport{}}, nil, nil)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		alg      string
		method   jwt.SigningMethod
		key      any
		accepted bool
	}{
		{"RS256", jwt.SigningMethodRS256, testPrivateKey, true},
		{"RS384", jwt.SigningMethodRS384, testPrivateKey, false},
		{"RS512", jwt.SigningMethodRS512, testPrivateKey, false},
		{"PS256", jwt.SigningMethodPS256, testPrivateKey, false},
		{"ES256", jwt.SigningMethodES256, ec, false},
		{"HS256", jwt.SigningMethodHS256, []byte("not-the-rsa-key"), false},
		{"none", jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, false},
	}
	for _, tc := range cases {
		t.Run(tc.alg, func(t *testing.T) {
			tok := jwt.NewWithClaims(tc.method, jwtutil.KrateoClaims{
				UserInfo:         jwtutil.UserInfo{Username: "alice"},
				RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))},
			})
			tok.Header["kid"] = testKeyID
			signed, err := tok.SignedString(tc.key)
			if err != nil {
				t.Fatalf("signing: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			r := httptest.NewRequest(http.MethodGet, "/events", nil).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer "+signed)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if tc.accepted && w.Code == http.StatusUnauthorized {
				t.Fatalf("%s refused with 401, want it past the bearer check (body=%s)", tc.alg, w.Body.String())
			}
			if !tc.accepted && w.Code != http.StatusUnauthorized {
				t.Fatalf("%s: status = %d, want 401", tc.alg, w.Code)
			}
		})
	}
}
