// Package main implements a thin SSE proxy that polls ClickHouse for new
// Kubernetes events and broadcasts them to connected browser clients using
// the Server-Sent Events (SSE) protocol.
//
// The Krateo frontend EventList widget connects to /notifications/ and listens
// for SSE messages whose `event:` field matches the compositionId. Each SSE
// message `data:` field contains a single SSEK8sEvent JSON object.
//
// Endpoints:
//
//	GET /events         JSON snapshot of recent events (SSEK8sEvent[]). Optional
//	                    query params: composition_id (UUID; server-side filter),
//	                    limit (1..200, default 200) and window (Go duration,
//	                    default and max 168h, otel_logs' TTL). X-Events-Status
//	                    says whether the answer is complete, partial or timed
//	                    out.
//	GET /notifications  the SSE stream. Optional composition_id query param
//	                    subscribes to a single composition's events; absent ⇒
//	                    the global firehose (client filters by SSE event name).
//	GET /health         unauthenticated liveness/readiness probe.
//
// /events and /notifications validate a krateo JWT the same way snowplow does
// (RS256 against authn's JWKS public key, derived from URL_AUTHN); see
// auth.go. With RBAC_SCOPING_ENABLED=true both endpoints additionally enforce
// server-side multi-tenant scoping: the caller's authorized-namespace set is
// derived from Kubernetes RBAC (SubjectAccessReview) and injected as a
// mandatory filter into the ClickHouse query and the SSE fan-out; see rbac.go.
// The only external dependency is the krateo plumbing JWT helper
// (github.com/krateo-platformops/plumbing) plus its golang-jwt transitive (which the
// tests also use directly, to sign tokens authn would never issue); the
// ClickHouse polling + SSE hub + K8s API client remain pure standard library.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
)

// ---------------------------------------------------------------------------
// SSEK8sEvent – the JSON structure expected by the Krateo frontend EventList.
// ---------------------------------------------------------------------------

// SSEK8sEvent matches the TypeScript interface in the Krateo frontend.
type SSEK8sEvent struct {
	Metadata struct {
		Name              string `json:"name"`
		Namespace         string `json:"namespace"`
		UID               string `json:"uid"`
		CreationTimestamp string `json:"creationTimestamp"`
	} `json:"metadata"`
	InvolvedObject struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		Namespace  string `json:"namespace"`
		UID        string `json:"uid"`
	} `json:"involvedObject"`
	Reason         string `json:"reason"`
	Message        string `json:"message"`
	Type           string `json:"type"` // "Normal" | "Warning"
	FirstTimestamp string `json:"firstTimestamp"`
	LastTimestamp  string `json:"lastTimestamp"`
	EventTime      string `json:"eventTime"`
	Source         struct {
		Component string `json:"component"`
	} `json:"source"`
	// CompositionID is the krateo.io/composition-id the event belongs to (empty
	// for cluster-wide events that carry no composition). Exposed so clients can
	// see/scope events by composition. Camel-cased to match the rest of this
	// payload (which mirrors the frontend SSEK8sEvent/EventV1 TS type).
	//
	// Kept as it is for compatibility: Composition below carries the same id
	// plus the composition's name and namespace.
	CompositionID string `json:"compositionId"`
	// Composition names the composition the event belongs to. It is present
	// only when the event carries a composition id; see EventComposition.
	Composition *EventComposition `json:"composition,omitempty"`
}

// EventComposition identifies an event's composition by id and, when the
// collector stamped them, by namespace and name.
//
// otel-collector 1.0.8 writes krateo.io/composition-name and
// krateo.io/composition-namespace into LogAttributes next to
// krateo.io/composition-id. Rows written before that carry the id only, so
// namespace and name are omitted when empty rather than sent as "": a client
// can tell "not known" from a composition really named "".
type EventComposition struct {
	ID        string `json:"id"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
}

// ---------------------------------------------------------------------------
// chRow – a row returned by the ClickHouse polling query (JSONEachRow format).
// Fields are extracted from the raw K8s event JSON stored in otel_logs.Body
// by the k8sobjects receiver, and the composition ID is enriched by the
// compositionresolver OTel processor.
// ---------------------------------------------------------------------------

type chRow struct {
	TsUnix int64 `json:"ts_unix"`
	// TsNanos and RowKey place a row in the poll's order and tell it from every other (pollSQL). Only the poll selects them. They travel as
	// strings: a JSON number does not hold 64 bits everywhere.
	TsNanos              int64  `json:"ts_nanos,string"`
	RowKey               uint64 `json:"row_key,string"`
	CompositionID        string `json:"composition_id"`
	CompositionName      string `json:"composition_name"`
	CompositionNamespace string `json:"composition_namespace"`
	ObjAPIVersion        string `json:"obj_apiversion"`
	ObjName              string `json:"obj_name"`
	ObjNamespace         string `json:"obj_namespace"`
	ObjUID               string `json:"obj_uid"`
	ObjKind              string `json:"obj_kind"`
	Reason               string `json:"reason"`
	Message              string `json:"message"`
	Type                 string `json:"type"`
	EventTime            string `json:"event_time"`
	SourceComponent      string `json:"source_component"`
}

func (row chRow) toSSEK8sEvent() SSEK8sEvent {
	var evt SSEK8sEvent
	evt.Metadata.Name = row.ObjName
	evt.Metadata.Namespace = row.ObjNamespace
	evt.Metadata.UID = row.ObjUID
	evt.Metadata.CreationTimestamp = row.EventTime
	evt.InvolvedObject.APIVersion = row.ObjAPIVersion
	evt.InvolvedObject.Kind = row.ObjKind
	evt.InvolvedObject.Name = row.ObjName
	evt.InvolvedObject.Namespace = row.ObjNamespace
	evt.InvolvedObject.UID = row.ObjUID
	evt.Reason = row.Reason
	evt.Message = row.Message
	evt.Type = row.Type
	evt.FirstTimestamp = row.EventTime
	evt.LastTimestamp = row.EventTime
	evt.EventTime = row.EventTime
	evt.Source.Component = row.SourceComponent
	evt.CompositionID = row.CompositionID
	if row.CompositionID != "" {
		evt.Composition = &EventComposition{
			ID:        row.CompositionID,
			Namespace: row.CompositionNamespace,
			Name:      row.CompositionName,
		}
	}
	return evt
}

// ---------------------------------------------------------------------------
// Hub – fan-out SSE messages to all connected clients.
// ---------------------------------------------------------------------------

type sseMessage struct {
	topic string
	data  []byte
	// namespace is the K8s namespace of the involved object (empty for
	// cluster-scoped events). The hub uses it to enforce per-client RBAC
	// namespace scoping at fan-out time (see rbac.go).
	namespace string
	// ts is the event's own time in unix seconds (the row's Timestamp): the scope lets a namespace's
	// events through only from its start (nsScope.since), so the live stream applies the same rule as
	// the history queries, event by event.
	ts int64
}

type client struct {
	ch chan sseMessage
	// topic is the single topic this client is subscribed to. Empty means
	// "all topics" (the global firehose): the client receives every message,
	// preserving the original behaviour where the browser filters client-side
	// by SSE event name. A non-empty topic means the client receives ONLY
	// messages broadcast under that exact topic (server-side per-composition
	// subscription).
	topic string
	// scope is the caller's RBAC-derived namespace scope (nil = scoping
	// disabled), resolved at connect time and re-resolved while the stream is
	// open (see handleSSE), so a revoked namespace stops arriving within the
	// scoper's cache TTL instead of at the next reconnect. Enforced server-side
	// on every message so a direct connection can never stream another
	// tenant's events. Atomic because the stream swaps it while the hub reads
	// it under its own lock.
	scope atomic.Pointer[nsScope]
}

// newClient is a subscriber with room for one full poll.
func newClient(topic string, scope *nsScope) *client {
	c := &client{ch: make(chan sseMessage, clientBuffer), topic: topic}
	c.scope.Store(scope)
	return c
}

// wants reports whether this client should receive the message: the topic must
// match the subscription AND the event's namespace must be within the caller's
// RBAC-derived scope.
//
// A client with no topic takes the global topic only. poll() publishes a row with a composition id
// on both topics, so matching every topic sent that client each of those rows twice.
func (c *client) wants(msg sseMessage) bool {
	topic := c.topic
	if topic == "" {
		topic = globalTopic
	}
	if topic != msg.topic {
		return false
	}
	return c.scope.Load().allows(msg.namespace, msg.ts)
}

// globalTopic carries every event. A composition's events are also published on its own id.
const globalTopic = "krateo"

type hub struct {
	mu      sync.RWMutex
	clients map[*client]struct{}
}

func newHub() *hub {
	return &hub{clients: make(map[*client]struct{})}
}

func (h *hub) register(c *client) {
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
}

func (h *hub) unregister(c *client) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
	close(c.ch)
}

// broadcast fans msg out to every client that wants it and reports (sent, dropped).
//
// IT RETURNS COUNTS RATHER THAN RECORDING THEM so the hub keeps no metrics dependency:
// the caller (poll) already holds one, and a hub that reaches for a meter is harder to
// test than one that returns numbers.
//
// WHY THE DROPPED COUNT MATTERS. The send is deliberately non-blocking — a slow client
// must not stall the fan-out — so an overflowing channel silently discards. The
// poller counts those rows as sent regardless (see pollAt), so they are lost
// permanently rather than delayed. That combination was entered 56 times in one morning
// on a production cluster, in bursts of 500 rows per 3s poll after an idle period, and NOTHING
// could say how much was lost: `delivered` was incremented after the send, so it counted
// ATTEMPTS. See sse-proxy#30.
func (h *hub) broadcast(msg sseMessage) (sent, dropped int64) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		if !c.wants(msg) {
			continue
		}
		// Non-blocking send: drop the message for slow clients rather than blocking.
		select {
		case c.ch <- msg:
			sent++
		default:
			dropped++
		}
	}
	return sent, dropped
}

func (h *hub) count() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

type config struct {
	clickhouseURL      string
	clickhouseUser     string
	clickhousePassword string
	listenAddr         string

	// /events read bounds. Zero means the built-in default (see the accessors),
	// so a config{} literal in a test behaves like a deployment with no env set.
	eventsTimeout    time.Duration
	eventsReqTimeout time.Duration
	eventsWindowDef  time.Duration
	eventsWindowMax  time.Duration

	// /audit query deadline. Zero means defaultAuditQueryTimeout.
	auditTimeout time.Duration
	// /audit end-to-end deadline. Zero means defaultAuditRequestTimeout.
	auditReqTimeout time.Duration
}

func loadConfig() config {
	return config{
		clickhouseURL:      getEnv("CLICKHOUSE_URL", "http://krateo-clickstack-clickhouse.clickhouse-system.svc:8123"),
		clickhouseUser:     getEnv("CLICKHOUSE_USER", "default"),
		clickhousePassword: getEnv("CLICKHOUSE_PASSWORD", ""),
		listenAddr:         getEnv("LISTEN_ADDR", ":8080"),
		eventsTimeout:      getEnvDuration("EVENTS_QUERY_TIMEOUT", defaultEventsQueryTimeout),
		eventsReqTimeout:   getEnvDuration("EVENTS_REQUEST_TIMEOUT", defaultEventsRequestTimeout),
		eventsWindowDef:    getEnvDuration("EVENTS_DEFAULT_WINDOW", defaultEventsWindow),
		eventsWindowMax:    getEnvDuration("EVENTS_MAX_WINDOW", defaultEventsMaxWindow),
		auditTimeout:       getEnvDuration("AUDIT_QUERY_TIMEOUT", defaultAuditQueryTimeout),
		auditReqTimeout:    getEnvDuration("AUDIT_REQUEST_TIMEOUT", defaultAuditRequestTimeout),
	}
}

// auditQueryTimeout bounds one /audit request's ClickHouse query. Like
// eventsQueryTimeout it stays below the caller's upstream timeout.
func (c config) auditQueryTimeout() time.Duration {
	if c.auditTimeout > 0 {
		return c.auditTimeout
	}
	return defaultAuditQueryTimeout
}

// auditRequestTimeout bounds one /audit request end to end: scope resolution
// and the query together.
func (c config) auditRequestTimeout() time.Duration {
	if c.auditReqTimeout > 0 {
		return c.auditReqTimeout
	}
	return defaultAuditRequestTimeout
}

// eventsRequestTimeout bounds one /events request end to end: scope
// resolution and every ClickHouse window together. It must stay below the
// caller's upstream timeout (snowplow: 10s).
func (c config) eventsRequestTimeout() time.Duration {
	if c.eventsReqTimeout > 0 {
		return c.eventsReqTimeout
	}
	return defaultEventsRequestTimeout
}

// eventsQueryBudget is the deadline for one /events request's ClickHouse work,
// given the request's end-to-end deadline: EVENTS_QUERY_TIMEOUT from now, or
// eventsAnswerMargin before the request deadline, whichever comes first. A
// request whose scope resolution was slow therefore still answers (partially)
// before its own deadline, instead of spending a full query budget on top.
func (c config) eventsQueryBudget(now, requestDeadline time.Time) time.Time {
	d := now.Add(c.eventsQueryTimeout())
	if cut := requestDeadline.Add(-eventsAnswerMargin); cut.Before(d) {
		return cut
	}
	return d
}

// eventsQueryTimeout bounds one /events request's ClickHouse work, all windows
// together. It must stay below the caller's upstream timeout (snowplow: 10s),
// or the caller gives up first and the client sees a 5xx instead of a partial
// answer.
func (c config) eventsQueryTimeout() time.Duration {
	if c.eventsTimeout > 0 {
		return c.eventsTimeout
	}
	return defaultEventsQueryTimeout
}

// eventsMaxWindow is the widest window a request may ask for.
func (c config) eventsMaxWindow() time.Duration {
	if c.eventsWindowMax > 0 {
		return c.eventsWindowMax
	}
	return defaultEventsMaxWindow
}

// eventsDefaultWindow is the window of a request that names none. It never
// exceeds eventsMaxWindow.
func (c config) eventsDefaultWindow() time.Duration {
	d := defaultEventsWindow
	if c.eventsWindowDef > 0 {
		d = c.eventsWindowDef
	}
	if m := c.eventsMaxWindow(); d > m {
		return m
	}
	return d
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// ---------------------------------------------------------------------------
// Poller – periodically queries ClickHouse and broadcasts new events.
// ---------------------------------------------------------------------------

// pollSQL reads one page of K8s events from otel_logs: from a second on, after a position, oldest first.
//
// THE ORDER is (Timestamp, row key), and the position is the last row of the page before, so a page can end inside a second and the next
// one goes on right after it.
//
// THE ROW KEY is a hash of Timestamp (nanoseconds) and the whole Body. Body is the watch notification as the API server sent it, with the event's
// uid, resourceVersion and count: a repetition of an event is another version of the object, so it has another Body and stays a row of its own.
// Two rows with one key are the same notification stored twice (an insert that was tried again).
//
// The time predicates MUST compare the bare columns (sse-proxy#25).
// It used to be `toUnixTimestamp(Timestamp) > lastSeenUnix`: a function over
// the column defeats every index, so each 3s poll scanned ALL k8s-events rows
// (measured on a production cluster: 730 granules / ~4.25M rows per poll, 828 polls an
// hour, ~3.25 of ClickHouse's 4-core limit). TimestampTime equals Timestamp cut to the second,
// so both predicates select the same rows. Which one prunes parts and granules depends on
// the table: the exporter's own has TimestampTime in its keys, others have Timestamp.
// Events are stored as raw JSON in Body by the k8sobjects receiver.
// The compositionresolver processor enriches LogAttributes with krateo.io/composition-id
// and, from otel-collector 1.0.8, krateo.io/composition-name and
// krateo.io/composition-namespace (empty on older rows; see EventComposition).
// %%Y, %%m etc. become %Y, %m after fmt.Sprintf substitutes %d for the timestamp.
const pollSQL = `SELECT
    toUnixTimestamp(Timestamp)                                                      AS ts_unix,
    toString(toUnixTimestamp64Nano(Timestamp))                                      AS ts_nanos,
    toString(cityHash64(Timestamp, Body))                                           AS row_key,
    ifNull(LogAttributes['krateo.io/composition-id'], '')                           AS composition_id,
    ifNull(LogAttributes['krateo.io/composition-name'], '')                         AS composition_name,
    ifNull(LogAttributes['krateo.io/composition-namespace'], '')                    AS composition_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'apiVersion'), '')   AS obj_apiversion,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'name'), '')         AS obj_name,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'namespace'), '')    AS obj_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'uid'), '')          AS obj_uid,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'kind'), '')         AS obj_kind,
    ifNull(JSONExtractString(Body, 'object', 'reason'), '')                         AS reason,
    ifNull(JSONExtractString(Body, 'object', 'message'), '')                        AS message,
    ifNull(JSONExtractString(Body, 'object', 'type'), 'Normal')                     AS type,
    coalesce(
        nullIf(JSONExtractString(Body, 'object', 'eventTime'), ''),
        nullIf(JSONExtractString(Body, 'object', 'lastTimestamp'), ''),
        formatDateTime(toDateTime(Timestamp), '%%Y-%%m-%%dT%%H:%%i:%%SZ', 'UTC')
    )                                                                                AS event_time,
    ifNull(JSONExtractString(Body, 'object', 'source', 'component'), '')            AS source_component
FROM otel_logs
WHERE ResourceAttributes['telemetry.source'] = 'k8s-events'
  AND JSONExtractString(Body, 'object', 'reason') != ''
  AND TimestampTime >= toDateTime(%d)
  AND Timestamp >= toDateTime64(%d, 9)
  AND (Timestamp, cityHash64(Timestamp, Body)) > (fromUnixTimestamp64Nano(toInt64(%d)), %d)
ORDER BY Timestamp ASC, cityHash64(Timestamp, Body) ASC
LIMIT %d
FORMAT JSONEachRow`

// rowPos is a place in the poll's order. The zero value is before every row.
type rowPos struct {
	nanos int64
	key   uint64
}

// pollQuery is the page of rows from the second `from` on, after pos.
func pollQuery(from int64, pos rowPos) string {
	// Everything before the position's second is behind it: let the index leave it out.
	if s := pos.nanos / int64(time.Second); s > from {
		from = s
	}
	return fmt.Sprintf(pollSQL, from, from, pos.nanos, pos.key, pollLimit)
}

// poller reads the newest events again and again and sends each one once.
//
// A row's Timestamp is the time the collector saw the event, and it is stored seconds later: the collector writes a batch about every five
// seconds, a batch can end inside a second, and a batch that had to be tried again is stored after a newer one. So a poll cannot go on
// from the newest second it has seen. It reads the last liveOverlap again and leaves out what it has sent, by row key.
type poller struct {
	cfg     config
	hub     *hub
	metrics *proxyMetrics
	client  *http.Client

	// from is the first second the stream may still send (unix). It only moves forward.
	from int64
	// newest is the newest second of a sent row, 0 before the first.
	newest int64
	// sent holds the rows that were sent, row key to second. Rows before from are dropped from it.
	sent map[uint64]int64
	// resume is where the next poll goes on when the last one ended before the last row; the zero value means it read them all.
	resume rowPos
}

// liveOverlap is how far behind the newest sent event a poll reads again: a row that is stored later than that after a newer one is not on the stream (it
// is in GET /events). It holds several batches of the collector.
const liveOverlap = 30 * time.Second

// maxPollPages caps the pages one poll reads; it goes on there next time. More than one page is needed only when the overlap holds more than pollLimit rows.
const maxPollPages = 10

// maxSentRows caps the memory of what was sent, about 1 MB. Above it the overlap gets shorter: the oldest rows are forgotten and from moves past them, so a
// row that was sent is never sent again.
const maxSentRows = 20000

// pollLimit caps one page, and the events one poll sends. Each client's buffer holds a full poll, so a poll can only drop for a
// client that is still behind on the previous one. With 64 slots, ordinary bursts of 68 to 257 rows
// dropped about 1 event in 9 on a production cluster (sse-proxy#30). A full buffer is about 500 encoded
// events per connected client.
const pollLimit = 500

// clientBuffer holds one poll for any client. A global client takes each row once; a composition
// client takes at most the rows of its composition.
const clientBuffer = pollLimit

// liveLookback is how far behind now the start of the stream rests while nobody is connected. It covers a row
// still on its way through the collector, and a client reconnecting after a short outage.
//
// The stream is live events only: history comes from GET /events. The cursor used to start an hour
// back and stay where it was while idle, so the first client after a boot or an idle period got
// the backlog at 500 rows per poll into a 64-slot buffer. Most of it was dropped, the cursor moved
// past it anyway, and current events were lost alongside (sse-proxy#30).
const liveLookback = 30 * time.Second

func liveCursor(now time.Time) int64 {
	return now.Add(-liveLookback).Unix()
}

func newPoller(cfg config, h *hub, m *proxyMetrics, client *http.Client) *poller {
	return &poller{
		cfg:     cfg,
		hub:     h,
		metrics: m,
		client:  client,
		from:    liveCursor(time.Now()) + 1,
		sent:    map[uint64]int64{},
	}
}

// moveFrom moves the start of the stream forward to the second s, never back, and forgets what was sent before it.
func (p *poller) moveFrom(s int64) {
	if s > p.from {
		p.from = s
	}
	seconds := make([]int64, 0, len(p.sent))
	for key, sec := range p.sent {
		if sec < p.from {
			delete(p.sent, key)
			continue
		}
		seconds = append(seconds, sec)
	}
	if len(seconds) <= maxSentRows {
		return
	}
	slices.Sort(seconds)
	// The newest second that does not fit goes as a whole: a second that is half forgotten would be sent again.
	p.from = seconds[len(seconds)-maxSentRows-1] + 1
	for key, sec := range p.sent {
		if sec < p.from {
			delete(p.sent, key)
		}
	}
}

func (p *poller) run(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			p.tick(ctx, now)
		}
	}
}

// tick polls for connected clients. With none it skips the query, and keeps the start live so the
// next client starts from now and not from when the last one left. What was sent stays known, so a
// client that comes back soon does not get it again.
func (p *poller) tick(ctx context.Context, now time.Time) {
	if p.hub.count() == 0 {
		p.moveFrom(liveCursor(now) + 1)
		p.resume = rowPos{}
		return
	}
	p.pollAt(ctx, now)
}

func (p *poller) poll(ctx context.Context) { p.pollAt(ctx, time.Now()) }

func (p *poller) pollAt(ctx context.Context, now time.Time) {
	if p.newest > 0 {
		// Not past now: a row with a time in the future must not end the overlap for the rows of the present.
		p.moveFrom(min(p.newest, now.Unix()) - int64(liveOverlap/time.Second))
	}

	// delivered counts SENDS THAT LANDED, not attempts. It used to be incremented once per
	// row after the broadcast, which made it agree with itself whether or not anything
	// reached a client (sse-proxy#30).
	var delivered, dropped int64
	count := 0
	pos := p.resume
pages:
	for page := 0; page < maxPollPages; page++ {
		rows, err := queryClickHouse(ctx, p.client, p.cfg, pollQuery(p.from, pos), nil)
		if err != nil {
			p.metrics.incPollError(ctx)
			slogErrorCtx(ctx, "poller", "clickhouse query failed", err)
			break
		}
		for _, row := range rows {
			if _, done := p.sent[row.RowKey]; !done {
				// A client's buffer holds pollLimit events: the rest waits for the next poll.
				if count == pollLimit {
					break pages
				}
				count++
				s, d := p.send(ctx, row)
				delivered += s
				dropped += d
				p.sent[row.RowKey] = row.TsUnix
				p.newest = max(p.newest, row.TsUnix)
			}
			pos = rowPos{nanos: row.TsNanos, key: row.RowKey}
		}
		if len(rows) < pollLimit {
			pos = rowPos{}
			break
		}
	}
	p.resume = pos

	if count > 0 {
		p.metrics.addEventsDelivered(ctx, delivered)
		// Recorded unconditionally, including zero: a dropped counter that only appears
		// once something is lost cannot be distinguished from one that was never wired.
		p.metrics.addEventsDropped(ctx, dropped)
		slogInfoCtx(ctx, "poller", "broadcasted events",
			slog.Int("count", count),
			slog.Int64("delivered", delivered),
			// On the log line too, because OTel export is DEFAULT-OFF: a counter nobody
			// exports is unreadable, and this is the one number an operator needs during
			// the burst rather than afterwards.
			slog.Int64("dropped", dropped),
			slog.Int64("last_seen", p.newest),
		)
	}
}

// send publishes one row to the clients that may see it and reports (sent, dropped).
func (p *poller) send(ctx context.Context, row chRow) (delivered, dropped int64) {
	data, err := json.Marshal(row.toSSEK8sEvent())
	if err != nil {
		slogErrorCtx(ctx, "poller", "event marshal failed", err)
		return 0, 0
	}

	// Global topic — mirrors eventsse behaviour where all events
	// are published under the "krateo" topic. The event's namespace rides
	// along so the hub can enforce per-client RBAC scoping at fan-out.
	delivered, dropped = p.hub.broadcast(sseMessage{topic: globalTopic, data: data, namespace: row.ObjNamespace, ts: row.TsUnix})

	// Composition-specific topic so per-composition listeners
	// only receive their own events.
	if row.CompositionID != "" {
		s, d := p.hub.broadcast(sseMessage{topic: row.CompositionID, data: data, namespace: row.ObjNamespace, ts: row.TsUnix})
		delivered += s
		dropped += d
	}
	return delivered, dropped
}

// ---------------------------------------------------------------------------
// Shared ClickHouse query helper
// ---------------------------------------------------------------------------

// clickhouseError is a non-200 answer from ClickHouse. code is the ClickHouse
// error code parsed from the "Code: N." prefix of the body (0 if absent).
type clickhouseError struct {
	status int
	code   int
	body   string
}

func (e *clickhouseError) Error() string {
	return fmt.Sprintf("clickhouse returned %d: %s", e.status, e.body)
}

var clickhouseCodeRe = regexp.MustCompile(`^Code: (\d+)\.`)

func newClickhouseError(status int, body []byte) *clickhouseError {
	e := &clickhouseError{status: status, body: string(body)}
	if m := clickhouseCodeRe.FindStringSubmatch(strings.TrimSpace(e.body)); m != nil {
		e.code, _ = strconv.Atoi(m[1])
	}
	return e
}

// ClickHouse error codes that mean "ran out of time", not "failed".
const (
	chTimeoutExceeded = 159 // TIMEOUT_EXCEEDED: max_execution_time passed
	chTooSlow         = 160 // TOO_SLOW: estimated to exceed max_execution_time
)

// isQueryTimeout reports whether err is the query deadline passing — ctx's own
// deadline, or ClickHouse enforcing the max_execution_time derived from it —
// as opposed to a failure or the caller going away.
func isQueryTimeout(ctx context.Context, err error) bool {
	var che *clickhouseError
	if errors.As(err, &che) {
		return che.code == chTimeoutExceeded || che.code == chTooSlow
	}
	return errors.Is(err, context.DeadlineExceeded) && errors.Is(ctx.Err(), context.DeadlineExceeded)
}

// statusClientClosedRequest is nginx's 499 "client closed request": the caller
// went away before the answer was ready. Nobody reads the response, so the code
// is for the server span and the access log.
//
// WHY NOT 500. A caller that gives up (a browser tab closed, a portal
// navigation, snowplow cutting the request at its own timeout) is not a server
// fault. As a 500 it was logged at ERROR as "clickhouse query failed" and the
// otelhttp server span got status Error. A 4xx server span is Unset by semconv,
// so with 499 the server span records the code without claiming a failure.
//
// The aborted ClickHouse request's CLIENT span is handled in clientspan.go: it
// stays Unset with sse_proxy.caller_canceled=true, where otelhttp alone would
// end it Error "context canceled". Whether the tail sampler keeps a 499 trace
// is decided by its own rules (the observability chart), not here.
const statusClientClosedRequest = 499

// callerGone reports whether the request's own context was canceled, which
// for an inbound request means the client went away. A deadline sse-proxy set
// itself is a context DERIVED from the request's, so it never makes the
// request's context report Canceled.
func callerGone(r *http.Request) bool {
	return errors.Is(r.Context().Err(), context.Canceled)
}

// answerCallerGone records that the caller went away: a 499 and an INFO line,
// never the ERROR a server-side failure gets. err is what the in-flight work
// returned when the cancellation reached it.
func answerCallerGone(w http.ResponseWriter, r *http.Request, component string, err error) {
	attrs := []any{slog.String("route", r.Pattern)}
	if err != nil {
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	slogInfoCtx(r.Context(), component, "caller canceled", attrs...)
	w.WriteHeader(statusClientClosedRequest)
}

// queryClickHouse runs query against ClickHouse over HTTP. Any params are
// passed as ClickHouse query parameters (param_<name>=<value> on the request
// URL) so the SQL can reference them safely as {name:Type} placeholders —
// values are bound by ClickHouse, never string-concatenated into the SQL.
//
// EVERY QUERY STOPS ON THE SERVER WHEN ITS CALLER STOPS WAITING. Before this,
// an abandoned query kept running: on a production cluster under load (2026-11-10) 2,438
// /events queries ran past the 10s at which snowplow had already given up, up
// to 64s, and ALL of them ran to completion, so every timed-out request kept
// burning ClickHouse CPU that the next requests needed. Two settings fix it:
//
//   - cancel_http_readonly_queries_on_client_close=1 kills the query when the
//     HTTP connection closes. ClickHouse honours it only for a READ-ONLY query,
//     and a POST is not read-only unless readonly is set, so readonly=2 is set
//     too (read-only, settings still changeable). Verified on a production cluster: a POST
//     abandoned after 2s ran to completion (6s) with the cancel setting alone,
//     and was killed (QUERY_WAS_CANCELLED) with readonly=2 added.
//   - max_execution_time, when ctx has a deadline, is the time remaining to it,
//     so ClickHouse stops at the same moment the caller does even if the
//     connection close is noticed late (cancellation is only checked between
//     blocks).
//
// This requires the ClickHouse user to allow changing settings (readonly 0 or
// 2); a readonly=1 user refuses any query that sets one.
func queryClickHouse(ctx context.Context, client *http.Client, cfg config, query string, params map[string]string) ([]chRow, error) {
	body, err := postClickHouse(ctx, client, cfg, query, params)
	if err != nil {
		return nil, err
	}
	var rows []chRow
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		if line == "" {
			continue
		}
		var row chRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			slogErrorCtx(ctx, "query", "row unmarshal failed", err, slog.String("line", line))
			continue
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// postClickHouse is the one ClickHouse round trip every read goes through
// (/events, the poller and /audit): it binds params, sets the server-side
// settings described on queryClickHouse, and returns the raw body of a 200 or a
// *clickhouseError for any other status.
func postClickHouse(ctx context.Context, client *http.Client, cfg config, query string, params map[string]string) ([]byte, error) {
	if client == nil {
		client = http.DefaultClient
	}
	u, err := url.Parse(cfg.clickhouseURL)
	if err != nil {
		return nil, fmt.Errorf("parse clickhouse url: %w", err)
	}
	q := u.Query()
	for k, v := range params {
		q.Set("param_"+k, v)
	}
	q.Set("readonly", "2")
	q.Set("cancel_http_readonly_queries_on_client_close", "1")
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("clickhouse query not started: %w", context.DeadlineExceeded)
		}
		q.Set("max_execution_time", strconv.FormatFloat(remaining.Seconds(), 'f', 3, 64))
	}
	u.RawQuery = q.Encode()
	endpoint := u.String()

	// NewRequestWithContext so the otelhttp transport (when installed) can
	// create a client span and inject the W3C traceparent into the request.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/plain")
	if cfg.clickhouseUser != "" {
		req.SetBasicAuth(cfg.clickhouseUser, cfg.clickhousePassword)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, newClickhouseError(resp.StatusCode, body)
	}
	return body, nil
}

// ---------------------------------------------------------------------------
// REST /events – returns recent K8s events as a plain JSON array of EventV1.
// The frontend's useGetEvents hook calls EVENTS_API_BASE_URL + "/events" and
// expects (await res.json()) as SSEK8sEvent[].
//
// Query parameters (all optional):
//   - composition_id: when present, only events for that composition are
//     returned (server-side filter). MUST be a UUID. Absent ⇒ all events
//     (the dashboard "all activity" view, the original behaviour).
//   - reason: when present, only events with exactly this reason. At most
//     maxReasonLength bytes, valid UTF-8 without control characters.
//   - involved_object_uid: when present, only events about the object with this
//     uid (involvedObject.uid). MUST be a UUID.
//   - limit: max rows to return; defaults to and is capped at defaultEventsLimit.
//   - window: how far back to look, as a Go duration ("6h", "90m"). Defaults to
//     EVENTS_DEFAULT_WINDOW and is capped at EVENTS_MAX_WINDOW. Every query is
//     time-bounded; there is no unbounded form.
//
// SQL-injection safety: no value is EVER concatenated into the SQL.
// composition_id and involved_object_uid are strictly validated as UUIDs and
// then bound as ClickHouse query parameters ({composition_id:String},
// {involved_object_uid:String}), reason as {reason:String}; limit is parsed to a
// bounded integer and bound as {limit:UInt32}; the window start is bound as
// {since:Int64}.
// ---------------------------------------------------------------------------

// defaultEventsLimit is both the default and the hard cap for /events.
const defaultEventsLimit = 200

// compositionPredicatePlaceholder is replaced (via strings.Replace, NOT
// fmt.Sprintf — the template contains literal ClickHouse % format directives)
// with either an empty string or the caller's optional filters: compositionIDFilter,
// reasonFilter, involvedObjectUIDFilter.
const compositionPredicatePlaceholder = "/*COMPOSITION_PREDICATE*/"

// namespacePredicatePlaceholder is replaced with either an empty string (no
// scoping / cluster-wide caller) or namespaceFilter (RBAC-scoped caller).
const namespacePredicatePlaceholder = "/*NAMESPACE_PREDICATE*/"

// eventsSQLTemplate has one placeholder for the optional composition predicate
// and one for the optional namespace predicate. The window bound is ALWAYS
// present. The row limit is bound via the {limit:UInt32} ClickHouse query
// parameter. (Single % in formatDateTime is correct: this string is NOT passed
// through fmt.Sprintf, unlike pollSQL.)
//
// THE WINDOW COMPARES BOTH TIME COLUMNS, as the poll does. otel_logs exists in two forms: one is partitioned and ordered by
// TimestampTime, the other by Timestamp, and each skips parts and granules only on its own column. TimestampTime is DEFAULT
// toDateTime(Timestamp), Timestamp cut to the second, so for a whole second `since` the two predicates select the same rows,
// whatever the server's time zone: since is a unix time in both.
const eventsSQLTemplate = `SELECT
    toUnixTimestamp(Timestamp)                                                      AS ts_unix,
    ifNull(LogAttributes['krateo.io/composition-id'], '')                           AS composition_id,
    ifNull(LogAttributes['krateo.io/composition-name'], '')                         AS composition_name,
    ifNull(LogAttributes['krateo.io/composition-namespace'], '')                    AS composition_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'apiVersion'), '')   AS obj_apiversion,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'name'), '')         AS obj_name,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'namespace'), '')    AS obj_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'uid'), '')          AS obj_uid,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'kind'), '')         AS obj_kind,
    ifNull(JSONExtractString(Body, 'object', 'reason'), '')                         AS reason,
    ifNull(JSONExtractString(Body, 'object', 'message'), '')                        AS message,
    ifNull(JSONExtractString(Body, 'object', 'type'), 'Normal')                     AS type,
    coalesce(
        nullIf(JSONExtractString(Body, 'object', 'eventTime'), ''),
        nullIf(JSONExtractString(Body, 'object', 'lastTimestamp'), ''),
        formatDateTime(toDateTime(Timestamp), '%Y-%m-%dT%H:%i:%SZ', 'UTC')
    )                                                                                AS event_time,
    ifNull(JSONExtractString(Body, 'object', 'source', 'component'), '')            AS source_component
FROM otel_logs
WHERE ResourceAttributes['telemetry.source'] = 'k8s-events'
  AND JSONExtractString(Body, 'object', 'reason') != ''/*COMPOSITION_PREDICATE*//*NAMESPACE_PREDICATE*/
  AND TimestampTime >= toDateTime({since:Int64})
  AND Timestamp >= toDateTime64({since:Int64}, 9)
ORDER BY Timestamp DESC
LIMIT {limit:UInt32}
FORMAT JSONEachRow`

// compositionIDFilter selects a composition's events — BOTH the events on the
// composition CR itself AND the events on the resources it manages — with a
// SINGLE map lookup, because one attribute now carries both.
//
// WHY THIS IS ONE PREDICATE AND NOT A UNION. It used to be
// (JSONExtractString(Body,...,'uid') = cid OR LogAttributes[...] = cid), on the
// premise that a composition CR "is the id" and so never carries its own
// composition-id label. otel-collector#11 retired that premise: resolveFromK8s
// now returns a ROOT composition's own metadata.uid as the composition-id, so
// the composition's own reconcile events are labelled like everything else.
// Measured on a production cluster 2026-10-12, devday-milan's own events over 12h matched
// by involvedObject.uid: 1,612 rows carried the label, 1 did not.
//
// WHY IT MATTERS. JSONExtractString over Body is a computed expression on a
// non-indexed column, so it cannot prune: every row surviving the
// telemetry.source predicate (2.21M of otel_logs' 109.5M on a production cluster) was JSON-parsed,
// and the endpoint cost ~2s REGARDLESS of result size — a filter matching nothing
// was the slowest case of all, because nothing could terminate the scan early.
// otel_logs already carries idx_log_attr_value, a bloom over mapValues(LogAttributes),
// so a map equality IS prunable and needs no schema change. Measured A/B on the
// shipped SELECT shape, medians of 3 interleaved rounds: the old OR predicate
// 18.49s for a composition with no events and 5.21s with events, against map-only
// 0.42s and 2.37s, on a 1.33s unfiltered control.
//
// THE COST, AND IT IS REAL. A row written while composition-id stamping was
// broken has no label and is now invisible to this query. That stamping decayed
// for any group/version minted after the collector pod started, because the
// upstream DeferredDiscoveryRESTMapper self-heal is dead (memCacheClient.Fresh()
// reports POPULATED, not current) — fixed in otel-collector 1.0.4 (#22/#24), so
// the window is closed GOING FORWARD, but affected rows persist for otel_logs'
// 7-day TTL. Measured split on a production cluster before the fix shipped: stable group/versions
// v0-1-0 3,224/3,225 and v0-3-0 8,159/8,165 (~99.9%), against freshly rolled
// v1-12-42 0/8 and v0-3-413 0/6. So the loss is concentrated entirely on
// components rolled during the decay window, not on long-lived compositions.
//
// NOT covered, and not fixable here: Pods. The controller labels the Deployment,
// not its pod template, so no Pod carries the label (0 of 156 on that cluster)
// and Pod events — the largest single source — stay unattributed. That needs the
// label propagated into pod templates, or the collector to walk ownerReferences.
const compositionIDFilter = "\n  AND LogAttributes['krateo.io/composition-id'] = {composition_id:String}"

// reasonFilter compares the event's reason exactly.
const reasonFilter = "\n  AND JSONExtractString(Body, 'object', 'reason') = {reason:String}"

// involvedObjectUIDFilter compares the uid of the object the event is about, exactly.
//
// The SECOND predicate decides. The FIRST one is only there to read less: a body with this uid holds its last group as a word, and a table with a text
// index over lower(Body) skips every granule without that word. Without such an index it spares the JSON parsing of the other rows.
const involvedObjectUIDFilter = "\n  AND hasToken(lower(Body), {involved_object_uid_word:String})" +
	"\n  AND JSONExtractString(Body, 'object', 'involvedObject', 'uid') = {involved_object_uid:String}"

// maxReasonLength is the longest reason the Kubernetes API accepts in an events.k8s.io/v1 Event, in bytes.
const maxReasonLength = 128

// clickhouseReasonParam checks a reason and writes it as a ClickHouse query parameter. ClickHouse reads the value of a parameter with backslash
// escapes, so a backslash is doubled; control characters, which would end the value, are refused.
func clickhouseReasonParam(reason string) (string, error) {
	if len(reason) > maxReasonLength || !utf8.ValidString(reason) || strings.ContainsFunc(reason, unicode.IsControl) {
		return "", fmt.Errorf("reason must be at most %d bytes of UTF-8 without control characters", maxReasonLength)
	}
	return strings.ReplaceAll(reason, `\`, `\\`), nil
}

// namespaceFilter is the predicate appended when the caller is RBAC-scoped to
// a set of namespaces (see rbac.go). The set is bound as a ClickHouse
// Array(String) parameter, never interpolated; every element is additionally
// validated as an RFC 1123 label before serialization (defence in depth).
// Cluster-scoped events (empty namespace) are excluded for scoped callers by
// construction: the empty namespace is never in the allowed set.
//
// IT IS TWO PREDICATES ON PURPOSE.
//
//   - The FIRST one prunes. ResourceAttributes['k8s.namespace.name'] is the
//     namespace of the Event object, which the k8sobjects receiver stamps on the
//     resource. otel_logs carries idx_res_attr_value, a bloom over
//     mapValues(ResourceAttributes), so this equality skips every granule that
//     holds no event of the caller's namespaces. The JSON predicate alone could
//     not: JSONExtractString over Body is computed per row, so a scoped read
//     JSON-parsed every k8s-events row in its window. Measured on a production cluster
//     (2026-11-10), a tenant namespace with 50 events: 206 granules / 1,222,877
//     rows / 1.38 GiB / ~3.1 CPU-s for the 7-day read, against 2 granules /
//     30,332 rows / 10 MiB / ~70 CPU-ms with this predicate.
//   - The SECOND one stays the authority on scope. The API server rejects an
//     Event whose involvedObject.namespace differs from its own namespace, so
//     for a namespaced object the two are equal (0 mismatches over 1.09M rows on
//     a production cluster). They DIFFER for an event about a cluster-scoped object: the
//     involved object has no namespace, but the Event lives in some namespace
//     (usually "default"). The resource predicate alone would hand those
//     cluster-wide events to a caller who may read events in that namespace;
//     the JSON predicate keeps excluding them, exactly as before.
//
// The first predicate is therefore a superset of the second, and the
// conjunction selects exactly the rows the JSON predicate alone selected.
//
// A tenant sees events from the creation of its namespace onwards: a lower bound on both time columns prunes
// by time (min_since), and the arrayExists below is the authority, an event passing only in its own
// namespace and from that namespace's own start (nsScope.since). All bound: namespaces Array(String),
// sinces Array(Int64) in the same order, min_since Int64.
const namespaceFilter = "\n  AND ResourceAttributes['k8s.namespace.name'] IN {namespaces:Array(String)}" +
	"\n  AND JSONExtractString(Body, 'object', 'involvedObject', 'namespace') IN {namespaces:Array(String)}" +
	"\n  AND TimestampTime >= toDateTime({min_since:Int64})" +
	"\n  AND Timestamp >= toDateTime64({min_since:Int64}, 9)" +
	"\n  AND arrayExists((n, s) -> JSONExtractString(Body, 'object', 'involvedObject', 'namespace') = n" +
	" AND Timestamp >= toDateTime64(s, 9), {namespaces:Array(String)}, {sinces:Array(Int64)})"

// Window defaults. A request may narrow the window with ?window=; it can never
// widen it past the maximum. The maximum matches otel_logs' 7-day TTL, so the
// cap never hides a row the table still holds.
//
// THE DEFAULT IS THE MAXIMUM, so a request without ?window= returns what it
// returned before every read was bounded: the newest rows the table holds, and
// no consumer has to change. The bound still matters with no window named: it
// is on both time columns, one of which the table is partitioned by, so the read skips
// any part older than 7 days that TTL has not merged away yet, and no query
// without a time bound can be built. What keeps the default cheap is the
// stepped plan below (1h, 24h, then 168h, stopping at the first window that
// fills the limit) and, for a scoped read, the prunable namespace predicate. A
// caller that wants less history, or a cheaper read of a sparse unscoped
// composition, passes a narrower ?window=.
const (
	defaultEventsWindow       = 7 * 24 * time.Hour
	defaultEventsMaxWindow    = 7 * 24 * time.Hour
	defaultEventsQueryTimeout = 4 * time.Second
	// defaultEventsRequestTimeout bounds one /events request end to end: RBAC
	// scope resolution and every ClickHouse window together. The query budget
	// above is a part of it, never added to it. It sits 2s below snowplow's 10s
	// upstream timeout, so even a request whose scope resolution was slow
	// answers before snowplow cuts it into a 499/5xx.
	defaultEventsRequestTimeout = 8 * time.Second
	// eventsAnswerMargin is held back from the ClickHouse budget when it is
	// cut to the request deadline, so the partial answer is written before the
	// deadline rather than at it.
	eventsAnswerMargin = 100 * time.Millisecond
	// defaultAuditRequestTimeout bounds one /audit request end to end, scope
	// resolution included; the query deadline is the smaller of
	// AUDIT_QUERY_TIMEOUT and what is left of this.
	defaultAuditRequestTimeout = 8 * time.Second
	// defaultAuditQueryTimeout bounds one /audit read. It is longer than the
	// /events one because /audit has no partial answer to give: a deadline is
	// a 500. krateo_audit is small (2,683 rows on a production cluster, 2026-11-10), so
	// a healthy read takes milliseconds and only a saturated ClickHouse comes
	// near it. It stays below snowplow's 10s upstream timeout.
	defaultAuditQueryTimeout = 8 * time.Second
)

// eventsWindowSteps are the narrower windows /events tries, newest first,
// before the requested window. Steps not narrower than the requested window are
// skipped, and the requested window always runs last. WHY THE RESULT IS
// IDENTICAL to querying the requested window directly: the query is
// `ORDER BY Timestamp DESC LIMIT n`. When a narrower window [since, now]
// already holds n rows, every row outside it is strictly older than every row
// inside it, so none of them can enter the top n — the narrow answer IS the
// full answer. A step holding fewer than n rows proves nothing, so the next
// (wider) one runs. Only the scan shrinks (devday-milan on a production cluster: 528
// granules for 7 days vs 4 for the last hour).
var eventsWindowSteps = []time.Duration{time.Hour, 24 * time.Hour}

// eventsWindowPlan returns the windows to try for a requested window: every
// step strictly narrower than it, then the window itself.
func eventsWindowPlan(window time.Duration) []time.Duration {
	plan := make([]time.Duration, 0, len(eventsWindowSteps)+1)
	for _, s := range eventsWindowSteps {
		if s < window {
			plan = append(plan, s)
		}
	}
	return append(plan, window)
}

// uuidRe matches an RFC 4122 UUID (the shape of a krateo composition id),
// case-insensitively. Used to reject anything that is not a UUID before the
// value is bound as a ClickHouse parameter (defence in depth).
var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// parseLimit parses the `limit` query param, returning a value in
// [1, defaultEventsLimit]. Empty/invalid/non-positive ⇒ defaultEventsLimit.
func parseLimit(raw string) int {
	if raw == "" {
		return defaultEventsLimit
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return defaultEventsLimit
	}
	if n > defaultEventsLimit {
		return defaultEventsLimit
	}
	return n
}

// parseWindow parses the `window` query param as a Go duration. Empty ⇒ def;
// above max ⇒ max. An unparseable or non-positive value is an error (HTTP 400):
// unlike limit, a caller who asks for a specific window should learn that it
// was not understood rather than silently receive a different one.
func parseWindow(raw string, def, max time.Duration) (time.Duration, error) {
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("window must be a positive duration such as 6h or 90m")
	}
	if d > max {
		return max, nil
	}
	return d, nil
}

// buildEventsQuery returns the SQL and the bound ClickHouse parameters for the
// given request query values, RBAC scope (nil scope or allowAll ⇒ no namespace
// predicate) and window start (unix seconds). It returns an error when
// composition_id or involved_object_uid is present but not a valid UUID, when
// reason is not acceptable (clickhouseReasonParam), when a scoped namespace is not
// a valid RFC 1123 label (which cannot happen for names obtained from the K8s
// API — defence in depth), or when since is not positive: every /events query
// is time-bounded, and there is deliberately no way to build one that is not.
// limit is always clamped to a safe range.
func buildEventsQuery(q url.Values, scope *nsScope, since int64) (string, map[string]string, error) {
	if since <= 0 {
		return "", nil, fmt.Errorf("events query must be time-bounded")
	}
	params := map[string]string{
		"limit": strconv.Itoa(parseLimit(q.Get("limit"))),
		"since": strconv.FormatInt(since, 10),
	}

	predicate := ""
	if cid := q.Get("composition_id"); cid != "" {
		if !uuidRe.MatchString(cid) {
			return "", nil, fmt.Errorf("composition_id must be a UUID")
		}
		predicate = compositionIDFilter
		params["composition_id"] = cid
	}
	if reason := q.Get("reason"); reason != "" {
		p, err := clickhouseReasonParam(reason)
		if err != nil {
			return "", nil, err
		}
		predicate += reasonFilter
		params["reason"] = p
	}
	if uid := q.Get("involved_object_uid"); uid != "" {
		if !uuidRe.MatchString(uid) {
			return "", nil, fmt.Errorf("involved_object_uid must be a UUID")
		}
		predicate += involvedObjectUIDFilter
		params["involved_object_uid"] = uid
		params["involved_object_uid_word"] = strings.ToLower(uid[strings.LastIndexByte(uid, '-')+1:])
	}

	nsPredicate := ""
	if scope.restricted() {
		names, froms := scope.windows()
		arr, err := clickhouseArrayParam(names)
		if err != nil {
			return "", nil, err
		}
		nsPredicate = namespaceFilter
		params["namespaces"] = arr
		params["sinces"] = clickhouseInt64ArrayParam(froms)
		params["min_since"] = strconv.FormatInt(minInt64(froms), 10)
	}

	query := strings.Replace(eventsSQLTemplate, compositionPredicatePlaceholder, predicate, 1)
	query = strings.Replace(query, namespacePredicatePlaceholder, nsPredicate, 1)
	return query, params, nil
}

// Values of the X-Events-Status response header.
const (
	// eventsStatusComplete: the body is the full answer for X-Events-Window.
	eventsStatusComplete = "complete"
	// eventsStatusPartial: the query deadline passed after a narrower window
	// finished. The body is the full answer for that narrower window, which
	// X-Events-Window reports, and nothing older.
	eventsStatusPartial = "partial"
	// eventsStatusTimeout: the query deadline passed before any window finished.
	// The body is an empty array and X-Events-Window is 0.
	eventsStatusTimeout = "timeout"
)

const (
	eventsStatusHeader = "X-Events-Status"
	eventsWindowHeader = "X-Events-Window"
)

// eventsResult is the outcome of a windowed /events read.
type eventsResult struct {
	rows []chRow
	// covered is the window the rows are a complete answer for.
	covered time.Duration
	status  string
}

// queryEventsWindowed runs the /events query narrowest-window-first (see
// eventsWindowPlan) and returns the first answer that is provably identical to
// the requested window's: a window that filled the limit, or the requested
// window itself.
//
// When the query deadline passes (ctx's own deadline, or ClickHouse's
// max_execution_time derived from it), it returns the last window that DID
// finish as a partial answer, or an empty timeout answer if none did, instead
// of an error. A cancelled caller (the client went away) is still an error.
func queryEventsWindowed(ctx context.Context, client *http.Client, cfg config, q url.Values, scope *nsScope, now time.Time, window time.Duration) (eventsResult, error) {
	limit := parseLimit(q.Get("limit"))
	best := eventsResult{rows: []chRow{}, status: eventsStatusTimeout}
	for _, w := range eventsWindowPlan(window) {
		query, params, err := buildEventsQuery(q, scope, now.Add(-w).Unix())
		if err != nil {
			return eventsResult{}, err
		}
		rows, err := queryClickHouse(ctx, client, cfg, query, params)
		if err != nil {
			if isQueryTimeout(ctx, err) {
				if best.covered > 0 {
					best.status = eventsStatusPartial
				}
				return best, nil
			}
			return eventsResult{}, err
		}
		if rows == nil {
			rows = []chRow{}
		}
		best = eventsResult{rows: rows, covered: w}
		if w == window || len(rows) >= limit {
			return eventsResult{rows: rows, covered: window, status: eventsStatusComplete}, nil
		}
	}
	// Unreachable: the plan always ends with the requested window.
	return eventsResult{}, fmt.Errorf("events window plan must end with the requested window")
}

// resolveRequestScope derives the caller's namespace scope from the verified
// identity in the request context. A nil scoper (scoping disabled) yields a
// nil scope (unrestricted). Errors mean the scope could NOT be established and
// the caller must fail closed (startup guarantees auth is enabled whenever the
// scoper is non-nil, so a missing identity here is a programming error, not a
// reachable state).
func resolveRequestScope(r *http.Request, scoper *rbacScoper) (*nsScope, error) {
	if scoper == nil {
		return nil, nil
	}
	ui, ok := userInfoFrom(r.Context())
	if !ok {
		return nil, fmt.Errorf("rbac scoping enabled but no verified identity on request")
	}
	return scoper.scopeFor(r.Context(), ui)
}

// setEventsHeaders announces how complete the body is. The headers are exposed
// to cross-origin readers because withCORS allows any origin, and a browser
// cannot read a custom response header the server does not expose.
func setEventsHeaders(w http.ResponseWriter, status string, covered time.Duration) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(eventsStatusHeader, status)
	w.Header().Set(eventsWindowHeader, strconv.FormatInt(int64(covered/time.Second), 10))
	w.Header().Add("Access-Control-Expose-Headers", eventsStatusHeader+", "+eventsWindowHeader)
}

func handleEvents(cfg config, client *http.Client, scoper *rbacScoper) http.HandlerFunc {
	// One throttle per handler: a saturated ClickHouse times out every request,
	// and a line per request would bury the log at exactly the moment it is read.
	timeoutLog := newLogThrottle(time.Minute)
	scopeTimeoutLog := newLogThrottle(time.Minute)
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		// ONE DEADLINE FOR THE WHOLE REQUEST. Until 1.5.1 the query deadline
		// started after scope resolution, so a slow resolution plus a full query
		// budget overran snowplow's 10s: on a production cluster (2026-11-11) a request's
		// first ClickHouse POST started 8.2s after it arrived. Now resolution
		// runs under the request deadline and the ClickHouse budget is cut to
		// what is left of it (eventsQueryBudget).
		rctx, rcancel := context.WithTimeout(ctx, cfg.eventsRequestTimeout())
		defer rcancel()

		scope, err := resolveRequestScope(r.WithContext(rctx), scoper)
		if err != nil {
			if callerGone(r) {
				answerCallerGone(w, r, "events", err)
				return
			}
			// Our own request deadline passed before the scope was known. That
			// is the situation of the query deadline passing before any window
			// finished, and it gets that answer: 200, an empty array,
			// X-Events-Status: timeout. Empty, never unscoped: no ClickHouse
			// query runs without a resolved scope. A resolution that FAILED (the
			// apiserver refused or erred) is still a 500 below.
			if errors.Is(err, context.DeadlineExceeded) && errors.Is(rctx.Err(), context.DeadlineExceeded) {
				if ok, suppressed := scopeTimeoutLog.allow(time.Now()); ok {
					slogWarnCtx(ctx, "events", "rbac scope resolution hit the request deadline; answered timeout with no rows",
						slog.Duration("request_timeout", cfg.eventsRequestTimeout()),
						slog.Int64("suppressed_since_last_log", suppressed),
					)
				}
				setEventsHeaders(w, eventsStatusTimeout, 0)
				fmt.Fprint(w, "[]")
				return
			}
			// Fail closed: no scope ⇒ no data.
			slogErrorCtx(ctx, "events", "rbac scope resolution failed", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		window, err := parseWindow(r.URL.Query().Get("window"), cfg.eventsDefaultWindow(), cfg.eventsMaxWindow())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if scope.nothingVisible() {
			// Authenticated but authorized for no namespace: empty result,
			// no ClickHouse round-trip.
			setEventsHeaders(w, eventsStatusComplete, window)
			fmt.Fprint(w, "[]")
			return
		}

		now := time.Now()
		// Validate the request (400 on a bad filter) before any
		// ClickHouse work; the windowed runner rebuilds per window.
		if _, _, err := buildEventsQuery(r.URL.Query(), scope, now.Add(-window).Unix()); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// The deadline covers every window together and sits below the caller's
		// own upstream timeout, so a slow read answers (partially) instead of
		// being cut off by the caller into a 5xx. queryClickHouse turns it into
		// ClickHouse's max_execution_time, so ClickHouse stops working too. It
		// is EVENTS_QUERY_TIMEOUT, cut to end eventsAnswerMargin before the
		// request deadline when scope resolution has used part of that.
		reqDeadline, _ := rctx.Deadline()
		qctx, cancel := context.WithDeadline(rctx, cfg.eventsQueryBudget(time.Now(), reqDeadline))
		defer cancel()
		res, err := queryEventsWindowed(qctx, client, cfg, r.URL.Query(), scope, now, window)
		if err != nil {
			// The caller went away: not our deadline (queryEventsWindowed turns
			// that into a partial answer), and not a ClickHouse failure.
			if callerGone(r) {
				answerCallerGone(w, r, "events", err)
				return
			}
			slogErrorCtx(ctx, "events", "clickhouse query failed", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if res.status != eventsStatusComplete {
			if ok, suppressed := timeoutLog.allow(time.Now()); ok {
				slogWarnCtx(ctx, "events", "events query hit its deadline; answered with what finished",
					slog.String("status", res.status),
					slog.Int64("covered_seconds", int64(res.covered/time.Second)),
					slog.Int64("requested_seconds", int64(window/time.Second)),
					slog.Duration("timeout", cfg.eventsQueryTimeout()),
					slog.Int64("suppressed_since_last_log", suppressed),
				)
			}
		}

		events := make([]SSEK8sEvent, 0, len(res.rows))
		for _, row := range res.rows {
			events = append(events, row.toSSEK8sEvent())
		}

		setEventsHeaders(w, res.status, res.covered)
		if err := json.NewEncoder(w).Encode(events); err != nil {
			slogErrorCtx(ctx, "events", "response encode failed", err)
		}
	}
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

func handleSSE(h *hub, scoper *rbacScoper) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming not supported", http.StatusInternalServerError)
			return
		}

		// The token's expiry ends the stream (below). requireBearer sets it on every request it
		// lets through, because the validator refuses a token without exp; a request without it
		// did not come through requireBearer, and a stream that nothing ends is not served.
		exp, ok := tokenExpiryFrom(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		// Resolve the caller's RBAC namespace scope BEFORE upgrading to a
		// stream; fail closed when it cannot be established. The scope is
		// re-resolved while the stream is open (rescope below).
		scope, err := resolveRequestScope(r, scoper)
		if err != nil {
			slogErrorCtx(r.Context(), "sse", "rbac scope resolution failed", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		// Announce the resolved scope BEFORE the stream opens. Absent header => this proxy
		// does not scope; see scopeHeaderValue.
		if v, ok := scope.scopeHeaderValue(); ok {
			w.Header().Set(scopeHeaderName, v)
			// withCORS sets Access-Control-Allow-Origin to "*", i.e. cross-origin use is expected —
			// and a cross-origin `fetch` CANNOT READ a custom response header unless the
			// server also exposes it. Omitting this would leave the header present on the
			// wire, invisible to the only consumer that wants it, and the failure would look
			// like the portal ignoring it.
			w.Header().Add("Access-Control-Expose-Headers", scopeHeaderName) // Add: withCORS exposes Retry-After
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no") // Disable nginx buffering

		// Optional per-composition subscription. When composition_id is present
		// the client receives ONLY that composition's events (the poller
		// broadcasts them under topic == composition_id). When absent the client
		// subscribes to the global firehose and filters client-side by event
		// name, the original behaviour.
		topic := r.URL.Query().Get("composition_id")

		c := newClient(topic, scope)
		h.register(c)
		defer h.unregister(c)

		// Initial comment confirms the connection to the browser.
		fmt.Fprintf(w, ": connected\n\n")
		flusher.Flush()

		keepalive := time.NewTicker(25 * time.Second)
		defer keepalive.Stop()

		// A stream is authorized once, at connect, but can stay open for hours (an agent that
		// subscribes on a user's behalf never closes it). Two things bound it to what its caller
		// may still see:
		//
		// expired: the stream ends when the token it was opened with expires, so it never outlives
		// that token. The client reconnects with a fresh one, which is validated again.
		expiry := time.NewTimer(time.Until(exp))
		defer expiry.Stop()
		expired := expiry.C
		// rescope: with RBAC scoping on, the caller's scope is resolved again every cache TTL and
		// replaces the connect-time one, so a namespace the caller lost stops arriving within at
		// most twice the TTL (the scoper may serve a cache entry up to one TTL old), instead of at
		// the next reconnect. A resolution that fails ends the stream: it fails closed, as at
		// connect.
		var rescope <-chan time.Time
		if scoper != nil {
			every := scoper.ttl
			if every <= 0 { // loadRBACScoper refuses it; a scoper built elsewhere may not
				every = defaultScopingCacheTTL
			}
			t := time.NewTicker(every)
			defer t.Stop()
			rescope = t.C
		}

		// sign-in check (signin.go, off unless an address is configured): ONE loop per token asks
		// about it while any of its streams is open and tells them all at once; this stream just
		// waits for that word. Nothing here asks anything.
		var signInEnd <-chan string
		if sw, watching := signInWatchFrom(r.Context()); watching {
			sub, done := sw.subscribe()
			defer done()
			signInEnd = sub.ch
		}
		// endedBySignIn is looked at before every message: select picks at random among what is ready,
		// and nothing queued may be written once the stream has been told to end.
		endedBySignIn := func() bool {
			select {
			case comment := <-signInEnd:
				fmt.Fprintf(w, ": %s\n\n", comment)
				flusher.Flush()
				return true
			default:
				return false
			}
		}

		for {
			select {
			case <-r.Context().Done():
				return
			case comment := <-signInEnd:
				fmt.Fprintf(w, ": %s\n\n", comment)
				flusher.Flush()
				return
			case <-keepalive.C:
				if endedBySignIn() {
					return
				}
				// SSE comment as a keepalive ping to prevent proxy timeouts.
				fmt.Fprintf(w, ": keepalive\n\n")
				flusher.Flush()
			case <-expired:
				// A comment, not a named event: every client already ignores comments, and the
				// end of the stream is what makes a client reconnect.
				slogInfoCtx(r.Context(), "sse", "stream ended: token expired")
				fmt.Fprintf(w, ": token expired\n\n")
				flusher.Flush()
				return
			case <-rescope:
				s, err := resolveRequestScope(r, scoper)
				if err != nil {
					slogErrorCtx(r.Context(), "sse", "stream ended: rbac scope re-resolution failed", err)
					fmt.Fprintf(w, ": scope unavailable\n\n")
					flusher.Flush()
					return
				}
				c.scope.Store(s)
			case msg, ok := <-c.ch:
				if !ok {
					return
				}
				// The hub checked the scope when it queued the message; check it again here, so a
				// message queued before the scope narrowed is not written after.
				if !c.scope.Load().allows(msg.namespace, msg.ts) {
					continue
				}
				if endedBySignIn() {
					return
				}
				fmt.Fprintf(w, "event: %s\ndata: %s\n\n", msg.topic, msg.data)
				flusher.Flush()
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

// routeInfo is one registered route: its ServeMux pattern and whether the route sits
// behind requireBearer. openapi_test.go compares this table with the OpenAPI document,
// so a route registered anywhere but through buildMux is invisible to that test.
type routeInfo struct {
	pattern       string
	authenticated bool
	// stream is true on the routes that keep a stream open. Every authenticated route asks the sign-in
	// check (signin.go); a stream asks it anew when it opens, and again while it is open.
	stream bool
}

// buildMux registers every route and returns the mux with the table of what it registered.
// Each endpoint except /health takes the JWT in the Authorization header or the session
// cookie, /openapi.json included: the service is usually published under one hostname for
// every path, and nothing but the probe endpoint is served to an anonymous caller.
// /health stays unauthenticated for k8s probes.
func buildMux(cfg config, auth authConfig, h *hub, client *http.Client, scoper, auditScoper *rbacScoper) (*http.ServeMux, []routeInfo) {
	mux := http.NewServeMux()
	var routes []routeInfo
	protected := func(pattern string, next http.HandlerFunc) {
		routes = append(routes, routeInfo{pattern: pattern, authenticated: true})
		mux.HandleFunc(pattern, auth.requireBearer(next))
	}
	// protectedStream is protected for the routes that keep a stream open.
	protectedStream := func(pattern string, next http.HandlerFunc) {
		routes = append(routes, routeInfo{pattern: pattern, authenticated: true, stream: true})
		mux.HandleFunc(pattern, auth.requireBearerStream(next))
	}
	open := func(pattern string, next http.HandlerFunc) {
		routes = append(routes, routeInfo{pattern: pattern})
		mux.HandleFunc(pattern, next)
	}
	protected("/events", handleEvents(cfg, client, scoper))
	// /audit is scoped to the caller's namespaces exactly like /events.
	protected("/audit", handleAudit(cfg, client, auditScoper))
	protectedStream("/notifications/", handleSSE(h, scoper))
	protectedStream("/notifications", handleSSE(h, scoper))
	open("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	})
	protected("/openapi.json", handleOpenAPI)
	return mux, routes
}

// newRouter builds every route; withCORS answers preflights before any authentication.
func newRouter(cfg config, auth authConfig, h *hub, client *http.Client, scoper, auditScoper *rbacScoper) http.Handler {
	mux, routes := buildMux(cfg, auth, h, client, scoper, auditScoper)
	if auth.signIn != nil {
		var asking []string
		for _, r := range routes {
			if r.authenticated {
				asking = append(asking, r.pattern)
			}
		}
		slogInfo("sse-proxy", "sign-in check ON", slog.String("routes", strings.Join(asking, " ")))
	}
	return withCORS(mux)
}

func main() {
	// Structured JSON logging as the process default (non-gated; parity with
	// authn/snowplow). Done first so every subsequent line is structured.
	initLogging()

	cfg := loadConfig()
	// Token verification is mandatory by design; a config that cannot resolve a
	// JWKS source is fatal (never fail-open to serving unauthenticated).
	auth, err := loadAuthConfig()
	if err != nil {
		slogError("sse-proxy", "auth configuration failed — token verification is mandatory", err)
		os.Exit(1)
	}
	auth.logStatus()

	// RBAC-derived multi-tenant scoping (see rbac.go). Misconfiguration is
	// fatal — the proxy must never start half-scoped (fail closed). Auth is
	// always enforced above, so the scoper always has a verified identity.
	scoper, err := loadRBACScoper()
	if err != nil {
		slogError("sse-proxy", "rbac scoping init failed", err)
		os.Exit(1)
	}
	scoper.logStatus()

	// /audit gets its own scoper so an audit-read capability is distinguishable from events access.
	// Identical to `scoper` unless AUDIT_SCOPING_* is set, so this is inert by default.
	auditScoper := loadAuditScoper(scoper)
	logAuditStatus(auditScoper, scoper)

	h := newHub()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// OTel setup is gated default-OFF (OTEL_TRACING_ENABLED / OTEL_METRICS_ENABLED).
	// When both are off this installs nothing and the wrappers below are skipped,
	// keeping the binary byte-identical in behaviour to the pre-OTel version.
	tel, shutdownTel := setupTelemetry(ctx)
	defer func() {
		shutdownCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		if err := shutdownTel(shutdownCtx); err != nil {
			slogError("telemetry", "shutdown error", err)
		}
	}()
	tel.logStatus()

	// Metrics instruments register on the global MeterProvider, which is a no-op
	// unless metrics are enabled — safe to init unconditionally.
	metrics, err := initMetrics(h)
	if err != nil {
		slogError("telemetry", "metric instrument init failed", err)
		metrics = nil
	}

	// Outbound HTTP client for the poller / events queries. When tracing is on,
	// wrap the transport with otelhttp so calls to ClickHouse are client-spanned
	// and propagate the W3C traceparent; otherwise use the default transport
	// unchanged.
	//
	// The tracer provider is wrapped so a request aborted because the caller
	// went away ends its client span Unset, not Error (clientspan.go).
	outboundClient := &http.Client{}
	if tel.tracingEnabled {
		outboundClient.Transport = newOutboundTransport(http.DefaultTransport, otel.GetTracerProvider())
	}

	p := newPoller(cfg, h, metrics, outboundClient)
	go p.run(ctx)

	router := newRouter(cfg, auth, h, outboundClient, scoper, auditScoper)

	// When tracing is on, wrap the router with otelhttp so inbound requests
	// get a server span and the browser's traceparent is extracted into the
	// request context. /health is filtered out (noise). The SSE handler keeps
	// its own http.Flusher behaviour intact: otelhttp.NewHandler does not buffer
	// the response — it wraps the ResponseWriter while preserving the Flusher
	// interface — so the long-lived stream still flushes per message. The server
	// span for an SSE connection therefore spans the connection lifetime (it
	// ends when the client disconnects); the short-lived /events fetch gets a
	// normal request-scoped span.
	handler := router
	if tel.tracingEnabled {
		handler = otelhttp.NewHandler(router, "sse-proxy",
			otelhttp.WithFilter(func(r *http.Request) bool {
				return r.URL.Path != "/health"
			}),
		)
	}

	srv := &http.Server{
		Addr:    cfg.listenAddr,
		Handler: handler,
	}

	// Graceful shutdown on SIGTERM/SIGINT (Kubernetes sends SIGTERM on pod stop).
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigCh
		slogInfo("sse-proxy", "received signal, shutting down gracefully", slog.String("signal", sig.String()))
		cancel()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slogError("sse-proxy", "http shutdown error", err)
		}
	}()

	slogInfo("sse-proxy", "listening", slog.String("addr", cfg.listenAddr))
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slogError("sse-proxy", "fatal server error", err)
		os.Exit(1)
	}
	slogInfo("sse-proxy", "stopped")
}
