package main

// The audience of a token (RFC 7519 §4.1.3), checked as snowplow does.
//
// authn's sign-in tokens carry no "aud" and are accepted. authn can also issue a token for one
// named recipient; the name is <service>.<namespace>, one per recipient. Such a token is accepted
// only when its "aud" lists a name in TOKEN_AUDIENCE. The check is part of validate (auth.go), the
// only place that reads a token, so every route that takes one has it.
//
// With no name configured, a token that carries an "aud" is refused: this proxy has no name, so no
// such token is meant for it. An "aud" that is an empty string or an empty list names nobody and is
// refused too; one of another type is an invalid token. A JSON null is no "aud".

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/krateo-platformops/plumbing/http/response"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	// envTokenAudience is the comma list of names this proxy is called by. The same variable as
	// snowplow's, which takes one name.
	envTokenAudience = "TOKEN_AUDIENCE"

	// causeTokenAudienceMismatch is details.causes[0].reason of the 401, with snowplow's name and text.
	causeTokenAudienceMismatch        = "TokenAudienceMismatch"
	causeTokenAudienceMismatchMessage = "the bearer token was issued for another recipient; this is a configuration fault, not a login problem"

	// reasonAudienceMismatch is the fixed reason on the log line and the counter.
	reasonAudienceMismatch = "audience_mismatch"
)

// parseTokenAudiences reads the comma list. Empty entries are dropped and an empty list is allowed.
// The error never repeats the value.
func parseTokenAudiences(raw string) ([]string, error) {
	var out []string
	for _, name := range strings.Split(raw, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if len(strings.Fields(name)) != 1 {
			return nil, fmt.Errorf("%s must be a comma list of names without whitespace inside a name", envTokenAudience)
		}
		out = append(out, name)
	}
	return out, nil
}

// defaultAudienceLog serves an authConfig built without one (tests that do not look at the log).
var defaultAudienceLog = newLogThrottle(time.Minute)

// newAudienceRefusals makes the counter of refused tokens. It counts every refusal, also those the
// throttled log line only sums up.
func newAudienceRefusals(m metric.Meter) (metric.Int64Counter, error) {
	return m.Int64Counter("sse_proxy_token_refusals_total",
		metric.WithDescription("Requests refused because their verified token was issued for another recipient, by reason."))
}

// countAudienceRefusal is nil-safe, for an authConfig built without the counter.
func (a authConfig) countAudienceRefusal(ctx context.Context) {
	if a.audienceRefusals != nil {
		a.audienceRefusals.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", reasonAudienceMismatch)))
	}
}

// refuseAudience answers 401 for a token that verified and is meant for another recipient. The body
// is snowplow's: the usual Status plus details.causes[0]. The log line, at most one a minute with
// the number held back, names the route and nothing from the token; the counter has every refusal.
func (a authConfig) refuseAudience(w http.ResponseWriter, r *http.Request) {
	a.countAudienceRefusal(r.Context())
	throttle := a.audienceLog
	if throttle == nil {
		throttle = defaultAudienceLog
	}
	if ok, suppressed := throttle.allow(time.Now()); ok {
		slogWarnCtx(r.Context(), "sse-proxy", "refused: the token was issued for another recipient",
			slog.String("reason", reasonAudienceMismatch),
			slog.String("route", r.Pattern),
			slog.Int64("suppressed_since_last_log", suppressed),
		)
	}
	st := response.New(http.StatusUnauthorized, fmt.Errorf("%w: %w", jwtutil.ErrTokenInvalid, jwtutil.ErrAudienceMismatch))
	st.Details = &response.StatusDetails{Causes: []response.StatusCause{{
		Type: causeTokenAudienceMismatch, Message: causeTokenAudienceMismatchMessage,
	}}}
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(st)
}
