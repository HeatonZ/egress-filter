package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HeatonZ/egress-filter/internal/pool"
	"github.com/HeatonZ/egress-filter/internal/resin"
)

// fakeResin serves the two control-plane calls the scheduler makes.
type fakeResin struct {
	srv     *httptest.Server
	leases  map[string][]resin.Lease // platform id -> leases
	deletes []string                 // "platform/account"
	tokens  map[string]string        // platform id -> bearer token seen
}

func newFakeResin(t *testing.T) *fakeResin {
	t.Helper()
	f := &fakeResin{leases: map[string][]resin.Lease{}, tokens: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/api/v1/platforms/"
		rest := strings.TrimPrefix(r.URL.Path, prefix)
		parts := strings.Split(rest, "/")
		if len(parts) < 2 || parts[1] != "leases" {
			http.NotFound(w, r)
			return
		}
		platform := parts[0]
		f.tokens[platform] = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": f.leases[platform],
				"total": len(f.leases[platform]),
			})
		case http.MethodDelete:
			account := ""
			if len(parts) >= 3 {
				account = parts[2]
			}
			f.deletes = append(f.deletes, platform+"/"+account)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// blockingResin holds the first DELETE open until the test releases it, so
// concurrent eviction behaviour is asserted with channels instead of sleeps.
type blockingResin struct {
	srv      *httptest.Server
	started  chan struct{}
	release  chan struct{}
	once     sync.Once
	arrivals atomic.Int32
	mu       sync.Mutex
	items    []resin.Lease
	status   int // set before issuing any requests; defaults to 204
}

func newBlockingResin(t *testing.T, leases []resin.Lease) *blockingResin {
	t.Helper()
	b := &blockingResin{
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
		items:   leases,
	}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/api/v1/platforms/"
		rest := strings.TrimPrefix(r.URL.Path, prefix)
		parts := strings.Split(rest, "/")
		if len(parts) < 2 || parts[1] != "leases" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			b.mu.Lock()
			items := append([]resin.Lease(nil), b.items...)
			b.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": items,
				"total": len(items),
			})
		case http.MethodDelete:
			if b.arrivals.Add(1) == 1 {
				b.started <- struct{}{}
				<-b.release
			}
			status := b.status
			if status == 0 {
				status = http.StatusNoContent
			}
			w.WriteHeader(status)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(func() {
		b.unblock()
		b.srv.Close()
	})
	return b
}

func (b *blockingResin) setLeases(leases []resin.Lease) {
	b.mu.Lock()
	b.items = leases
	b.mu.Unlock()
}

func (b *blockingResin) unblock() {
	b.once.Do(func() { close(b.release) })
}

func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newPool() *pool.Pool {
	return pool.New(pool.Options{FailThreshold: 5, RecoverThreshold: 1})
}

// Two Resin instances must both be discovered, and each route must remember
// which instance owns it: the data path has no other way to pick the right
// password when it dials.
func TestDiscoverFansOutAcrossInstances(t *testing.T) {
	f := newFakeResin(t)
	f.leases["p1"] = []resin.Lease{{PlatformID: "p1", Account: "leaseA", EgressIP: "1.1.1.1"}}
	f.leases["p2"] = []resin.Lease{{PlatformID: "p2", Account: "leaseB", EgressIP: "2.2.2.2"}}

	p := newPool()
	s := New(p, nil, Config{Platform: "opencode"}, quiet())
	s.Sources = []Source{
		{Name: "a", Client: resin.New(f.srv.URL, "ta"), PlatformID: "p1"},
		{Name: "b", Client: resin.New(f.srv.URL, "tb"), PlatformID: "p2"},
	}

	s.discover(context.Background())

	snaps := p.Snapshots()
	if len(snaps) != 2 {
		t.Fatalf("routes = %d, want 2: %+v", len(snaps), snaps)
	}
	byKey := map[string]pool.Snapshot{}
	for _, sn := range snaps {
		byKey[sn.Key] = sn
	}
	for key, upstream := range map[string]string{"a/leaseA": "a", "b/leaseB": "b"} {
		sn, ok := byKey[key]
		if !ok {
			t.Fatalf("route %q missing, got %v", key, keysOf(snaps))
		}
		if sn.Upstream != upstream {
			t.Fatalf("route %q upstream = %q, want %q", key, sn.Upstream, upstream)
		}
		if sn.Lease == "" {
			t.Fatalf("route %q lost its lease name", key)
		}
	}
	if f.tokens["p1"] != "ta" || f.tokens["p2"] != "tb" {
		t.Fatalf("each instance must be read with its own token, saw %v", f.tokens)
	}
}

// One instance keeps the historical bare-account key so existing status output
// remains stable.
func TestDiscoverSingleInstanceKeepsBareKey(t *testing.T) {
	f := newFakeResin(t)
	f.leases["p1"] = []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}}
	p := newPool()
	s := New(p, resin.New(f.srv.URL, "ta"), Config{PlatformID: "p1", Platform: "opencode"}, quiet())
	s.discover(context.Background())
	snaps := p.Snapshots()
	if len(snaps) != 1 || snaps[0].Key != "leaseA" {
		t.Fatalf("routes = %+v, want one bare leaseA", snaps)
	}
}

// Eviction must reach the instance that owns the route, with that instance's
// token and the bare lease name.
func TestEvictUsesOwningInstance(t *testing.T) {
	f := newFakeResin(t)
	f.leases["p1"] = []resin.Lease{{Account: "leaseA"}}
	f.leases["p2"] = []resin.Lease{{Account: "leaseB"}}

	p := newPool()
	s := New(p, nil, Config{
		Platform: "opencode",
		Evict:    true,
	}, quiet())
	s.Sources = []Source{
		{Name: "a", Client: resin.New(f.srv.URL, "ta"), PlatformID: "p1"},
		{Name: "b", Client: resin.New(f.srv.URL, "tb"), PlatformID: "p2"},
	}
	s.discover(context.Background())
	// Eviction only applies to a route live traffic has already withdrawn.
	for i := 0; i < 5; i++ {
		p.Record("b/leaseB", pool.VerdictBlocked, 0, "blocked")
	}

	s.evict(context.Background(), "b/leaseB")

	if len(f.deletes) != 1 || f.deletes[0] != "p2/leaseB" {
		t.Fatalf("deletes = %v, want [p2/leaseB]", f.deletes)
	}
	if f.tokens["p2"] != "tb" {
		t.Fatalf("delete used token %q, want tb", f.tokens["p2"])
	}
	if s.Evicted() != 1 {
		t.Fatalf("evicted = %d, want 1", s.Evicted())
	}
}

// A lease re-allocated onto a new node is a fresh egress: the old verdict must
// not follow it, or the route stays blocked forever with no probe to clear it.
func TestDiscoverResetsHealthWhenEgressChanges(t *testing.T) {
	f := newFakeResin(t)
	f.leases["p1"] = []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}}
	p := newPool()
	s := New(p, resin.New(f.srv.URL, "ta"), Config{PlatformID: "p1", Platform: "opencode"}, quiet())

	s.discover(context.Background())
	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictBlocked, 0, "blocked")
	}
	if !p.Blocked("leaseA") {
		t.Fatalf("setup: leaseA should be blocked")
	}

	f.leases["p1"] = []resin.Lease{{Account: "leaseA", EgressIP: "9.9.9.9"}}
	s.discover(context.Background())

	if p.Blocked("leaseA") {
		t.Fatal("leaseA stayed blocked after its egress changed")
	}
}

func keysOf(snaps []pool.Snapshot) []string {
	out := make([]string, 0, len(snaps))
	for _, sn := range snaps {
		out = append(out, sn.Key)
	}
	return out
}

// A client can name a lease discovery has never seen, because Resin creates it
// on demand. Eviction must still reach the right instance for such a route, and
// must delete the bare lease name.
func TestEvictClientNamedLease(t *testing.T) {
	f := newFakeResin(t)
	f.leases["p2"] = []resin.Lease{{Account: "other"}}

	p := newPool()
	s := New(p, nil, Config{Platform: "opencode", Evict: true}, quiet())
	s.Sources = []Source{
		{Name: "a", Client: resin.New(f.srv.URL, "ta"), PlatformID: "p1"},
		{Name: "b", Client: resin.New(f.srv.URL, "tb"), PlatformID: "p2"},
	}
	s.discover(context.Background())

	// The client pins a lease on instance b that discovery does not list.
	p.Ensure(pool.Route{Key: "b/brandnew", Lease: "brandnew", Upstream: "b"})
	for i := 0; i < 5; i++ {
		p.Record("b/brandnew", pool.VerdictBlocked, 0, "blocked")
	}

	s.evict(context.Background(), "b/brandnew")

	if len(f.deletes) != 1 || f.deletes[0] != "p2/brandnew" {
		t.Fatalf("deletes = %v, want [p2/brandnew]", f.deletes)
	}
	if f.tokens["p2"] != "tb" {
		t.Fatalf("delete used token %q, want tb", f.tokens["p2"])
	}
}

// Eviction must clear the failure streak it just acted on. The failures belonged
// to the old egress; carrying them over would withdraw the re-allocated route on
// its first unlucky response.
func TestEvictClearsTheStreakItActedOn(t *testing.T) {
	f := newFakeResin(t)
	f.leases["p1"] = []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}}
	p := newPool()
	s := New(p, resin.New(f.srv.URL, "ta"),
		Config{PlatformID: "p1", Platform: "opencode", Evict: true}, quiet())
	s.discover(context.Background())

	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}
	if !p.Blocked("leaseA") {
		t.Fatalf("setup: leaseA should be blocked")
	}

	s.evict(context.Background(), "leaseA")

	if len(f.deletes) != 1 {
		t.Fatalf("deletes = %v, want one delete", f.deletes)
	}
	if p.Blocked("leaseA") {
		t.Fatal("leaseA stayed blocked after its lease was deleted and re-allocated")
	}
	for _, sn := range p.Snapshots() {
		if sn.Key == "leaseA" && sn.ConsecFail != 0 {
			t.Fatalf("consec_fail = %d, want 0 after eviction", sn.ConsecFail)
		}
	}
	if _, ok := p.Pick(); !ok {
		t.Fatal("the re-allocated route must be selectable again")
	}
}

// A deletion that fails must not retire the route either: blocked routes are
// never selected, so nothing else would ever queue another attempt.
func TestFailedEvictionStillReleasesTheWithdrawal(t *testing.T) {
	f := newFakeResin(t)
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			http.Error(w, "control plane down", http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []resin.Lease{{Account: "leaseA"}}, "total": 1,
		})
	})
	p := newPool()
	s := New(p, resin.New(f.srv.URL, "ta"),
		Config{PlatformID: "p1", Platform: "opencode", Evict: true}, quiet())
	s.discover(context.Background())

	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}
	s.evict(context.Background(), "leaseA")

	if s.EvictFailed() != 1 {
		t.Fatalf("evict_failed = %d, want 1", s.EvictFailed())
	}
	if p.Blocked("leaseA") {
		t.Fatal("a failed deletion must not leave the route blocked forever")
	}
}

// Repeated withdrawals must delete every time: there is no time window in
// which a fresh block is forced to keep using the old lease.
func TestEvictionRepeatsWithoutCooldown(t *testing.T) {
	f := newFakeResin(t)
	f.leases["p1"] = []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	p := pool.New(pool.Options{
		FailThreshold:    5,
		RecoverThreshold: 1,
		Now:              func() time.Time { return now },
	})
	s := New(p, resin.New(f.srv.URL, "ta"),
		Config{PlatformID: "p1", Platform: "opencode", Evict: true}, quiet())
	s.discover(context.Background())

	for round := 0; round < 2; round++ {
		for i := 0; i < 5; i++ {
			p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
		}
		s.evict(context.Background(), "leaseA")
		if p.Blocked("leaseA") {
			t.Fatalf("round %d: leaseA stayed blocked", round)
		}
		if round == 0 {
			// A duplicate queued eviction for the already-healthy route must not
			// delete again, and the clock has not moved.
			s.evict(context.Background(), "leaseA")
			if len(f.deletes) != 1 {
				t.Fatalf("deletes after duplicate healthy eviction = %v, want 1", f.deletes)
			}
		}
	}
	if len(f.deletes) != 2 {
		t.Fatalf("deletes = %v, want one per withdrawal", f.deletes)
	}
}

func TestConcurrentEvictionsSendOneDelete(t *testing.T) {
	b := newBlockingResin(t, []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}})
	p := newPool()
	s := New(p, resin.New(b.srv.URL, "ta"),
		Config{PlatformID: "p1", Platform: "opencode", Evict: true}, quiet())
	s.discover(context.Background())
	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}

	const workers = 8
	start := make(chan struct{})
	done := make(chan struct{}, workers)
	for i := 0; i < workers; i++ {
		go func() {
			<-start
			s.evict(context.Background(), "leaseA")
			done <- struct{}{}
		}()
	}
	close(start)
	waitSignal(t, b.started, "the first DELETE to arrive")

	for i := 0; i < workers-1; i++ {
		waitSignal(t, done, "a duplicate eviction to be refused")
	}
	if got := b.arrivals.Load(); got != 1 {
		t.Fatalf("DELETE requests while the first is in flight = %d, want 1", got)
	}

	b.unblock()
	waitSignal(t, done, "the owning eviction to finish")
	if got := b.arrivals.Load(); got != 1 {
		t.Fatalf("total DELETE requests = %d, want 1", got)
	}
}

func TestInFlightEvictionSurvivesReset(t *testing.T) {
	b := newBlockingResin(t, []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}})
	p := newPool()
	s := New(p, resin.New(b.srv.URL, "ta"),
		Config{PlatformID: "p1", Platform: "opencode", Evict: true}, quiet())
	s.discover(context.Background())
	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}

	first := make(chan struct{})
	go func() {
		s.evict(context.Background(), "leaseA")
		close(first)
	}()
	waitSignal(t, b.started, "the first DELETE to arrive")

	// A discovery-time health reset for a re-allocated egress must not make the
	// still-running DELETE claimable again once the route fails behind it.
	p.Reset("leaseA")
	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}
	second := make(chan struct{})
	go func() {
		s.evict(context.Background(), "leaseA")
		close(second)
	}()
	waitSignal(t, second, "the second eviction to be refused")
	if got := b.arrivals.Load(); got != 1 {
		t.Fatalf("DELETE requests while the first is in flight = %d, want 1", got)
	}

	b.unblock()
	waitSignal(t, first, "the first eviction to finish")
}

func TestInFlightEvictionSurvivesDiscoveryDeleteAndRecreate(t *testing.T) {
	b := newBlockingResin(t, []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}})
	p := newPool()
	s := New(p, resin.New(b.srv.URL, "ta"),
		Config{PlatformID: "p1", Platform: "opencode", Evict: true}, quiet())
	s.discover(context.Background())
	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}

	first := make(chan struct{})
	go func() {
		s.evict(context.Background(), "leaseA")
		close(first)
	}()
	waitSignal(t, b.started, "the first DELETE to arrive")

	// Discovery stops seeing the lease, drops the route, and a queued eviction
	// arrives before a client recreates the route via Ensure.
	b.setLeases(nil)
	s.discover(context.Background())
	s.evict(context.Background(), "leaseA")

	p.Ensure(pool.Route{Key: "leaseA", Lease: "leaseA", Upstream: "default"})
	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}
	second := make(chan struct{})
	go func() {
		s.evict(context.Background(), "leaseA")
		close(second)
	}()
	waitSignal(t, second, "the recreated route's eviction to be refused")
	if got := b.arrivals.Load(); got != 1 {
		t.Fatalf("DELETE requests while the first is in flight = %d, want 1", got)
	}

	b.unblock()
	waitSignal(t, first, "the first eviction to finish")
}

// The scheduler's Run loop is a single consumer; this calls evict directly to
// show the pool guard itself is keyed by the full upstream/account route key.
func TestInFlightEvictionDoesNotBlockAnotherUpstream(t *testing.T) {
	slow := newBlockingResin(t, []resin.Lease{{Account: "lease1", EgressIP: "1.1.1.1"}})
	fast := newFakeResin(t)
	fast.leases["p2"] = []resin.Lease{{Account: "lease1", EgressIP: "2.2.2.2"}}

	p := newPool()
	s := New(p, nil, Config{Platform: "opencode", Evict: true}, quiet())
	s.Sources = []Source{
		{Name: "a", Client: resin.New(slow.srv.URL, "ta"), PlatformID: "p1"},
		{Name: "b", Client: resin.New(fast.srv.URL, "tb"), PlatformID: "p2"},
	}
	s.discover(context.Background())
	for _, key := range []string{"a/lease1", "b/lease1"} {
		for i := 0; i < 5; i++ {
			p.Record(key, pool.VerdictServerError, 0, "upstream 429")
		}
	}

	first := make(chan struct{})
	go func() {
		s.evict(context.Background(), "a/lease1")
		close(first)
	}()
	waitSignal(t, slow.started, "the first upstream's DELETE to arrive")

	s.evict(context.Background(), "b/lease1")
	if len(fast.deletes) != 1 || fast.deletes[0] != "p2/lease1" {
		t.Fatalf("second upstream deletes = %v, want [p2/lease1]", fast.deletes)
	}
	if got := slow.arrivals.Load(); got != 1 {
		t.Fatalf("first upstream DELETE requests = %d, want 1", got)
	}

	slow.unblock()
	waitSignal(t, first, "the first upstream's eviction to finish")
}

func TestEvictionRetriesImmediatelyAfterFailedDelete(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}}, "total": 1,
			})
			return
		}
		if calls.Add(1) == 1 {
			http.Error(w, "control plane down", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	p := newPool()
	s := New(p, resin.New(srv.URL, "ta"),
		Config{PlatformID: "p1", Platform: "opencode", Evict: true}, quiet())
	s.discover(context.Background())

	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}
	s.evict(context.Background(), "leaseA")
	if s.EvictFailed() != 1 || p.Blocked("leaseA") {
		t.Fatalf("failed attempt: failed=%d blocked=%v, want 1/false", s.EvictFailed(), p.Blocked("leaseA"))
	}

	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}
	s.evict(context.Background(), "leaseA")
	if got := calls.Load(); got != 2 {
		t.Fatalf("DELETE requests after failure = %d, want immediate retry (2)", got)
	}
	if s.Evicted() != 1 || p.Blocked("leaseA") {
		t.Fatalf("retry: evicted=%d blocked=%v, want 1/false", s.Evicted(), p.Blocked("leaseA"))
	}
}

// A failed DELETE must release its guard without erasing a suspect route's
// mixed-failure evidence received while the request was in flight.
func TestFailedEvictionPreservesInterveningMixedFailures(t *testing.T) {
	b := newBlockingResin(t, []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}})
	b.status = http.StatusBadGateway
	p := newPool()
	s := New(p, resin.New(b.srv.URL, "ta"),
		Config{PlatformID: "p1", Platform: "opencode", Evict: true}, quiet())
	s.discover(context.Background())
	p.Record("leaseA", pool.VerdictRateLimited, 0, "upstream 429")

	first := make(chan struct{})
	go func() {
		s.evict(context.Background(), "leaseA")
		close(first)
	}()
	waitSignal(t, b.started, "the DELETE to arrive")

	// This is the existing mixed-verdict counting: a 500 adds to the streak,
	// but has the ordinary threshold of five, leaving the route suspect.
	p.Record("leaseA", pool.VerdictServerError, 0, "upstream 500")
	b.unblock()
	waitSignal(t, first, "the failed eviction to finish")
	var after pool.Snapshot
	for _, sn := range p.Snapshots() {
		if sn.Key == "leaseA" {
			after = sn
		}
	}
	if after.State != pool.StateSuspect || after.ConsecFail != 2 {
		t.Fatalf("failed DELETE erased mixed evidence: state=%v failures=%d, want suspect/2", after.State, after.ConsecFail)
	}

	for i := 0; i < 3; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 500")
	}
	if !p.Blocked("leaseA") {
		t.Fatal("three more 500s must reach the shared threshold of five")
	}
	s.evict(context.Background(), "leaseA")
	if got := b.arrivals.Load(); got != 2 {
		t.Fatalf("DELETE requests = %d, want immediate retry (2)", got)
	}
}

func TestCanceledEvictionReleasesGuardForRetry(t *testing.T) {
	entered := make(chan struct{}, 1)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []resin.Lease{{Account: "leaseA", EgressIP: "1.1.1.1"}}, "total": 1,
			})
			return
		}
		if calls.Add(1) == 1 {
			entered <- struct{}{}
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	p := newPool()
	s := New(p, resin.New(srv.URL, "ta"),
		Config{PlatformID: "p1", Platform: "opencode", Evict: true}, quiet())
	s.discover(context.Background())
	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan struct{})
	go func() {
		s.evict(ctx, "leaseA")
		close(first)
	}()
	waitSignal(t, entered, "the DELETE to reach the control plane")
	cancel()
	waitSignal(t, first, "the canceled eviction to finish")
	if s.EvictFailed() != 1 || p.Blocked("leaseA") {
		t.Fatalf("canceled attempt: failed=%d blocked=%v, want 1/false", s.EvictFailed(), p.Blocked("leaseA"))
	}

	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}
	s.evict(context.Background(), "leaseA")
	if got := calls.Load(); got != 2 {
		t.Fatalf("DELETE requests after cancellation = %d, want immediate retry (2)", got)
	}
	if s.Evicted() != 1 || p.Blocked("leaseA") {
		t.Fatalf("retry: evicted=%d blocked=%v, want 1/false", s.Evicted(), p.Blocked("leaseA"))
	}
}

// With eviction disabled there is no new lease to wait for, so the withdrawal
// must be cleared in place instead of retiring the route.
func TestEvictDisabledStillClearsTheCount(t *testing.T) {
	f := newFakeResin(t)
	f.leases["p1"] = []resin.Lease{{Account: "leaseA"}}
	p := newPool()
	s := New(p, resin.New(f.srv.URL, "ta"), Config{PlatformID: "p1", Platform: "opencode"}, quiet())
	s.discover(context.Background())

	for i := 0; i < 5; i++ {
		p.Record("leaseA", pool.VerdictServerError, 0, "upstream 429")
	}
	s.evict(context.Background(), "leaseA")

	if len(f.deletes) != 0 {
		t.Fatalf("deletes = %v, want none with eviction disabled", f.deletes)
	}
	if p.Blocked("leaseA") {
		t.Fatal("a route must not stay blocked when no eviction will ever re-allocate it")
	}
}
