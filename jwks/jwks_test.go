package jwks

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// testKeySet builds a single-key JWKS for use as a test server's response
// body.
func testKeySet(t *testing.T) jose.JSONWebKeySet {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	jwk := jose.JSONWebKey{
		Key:       key.Public(),
		KeyID:     "test-kid",
		Algorithm: string(jose.ES256),
		Use:       "sig",
	}
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}}
}

// testJWKSServer starts a JWKS server backed by a single test key. tenants,
// if non-nil, records the X-Tenant-ID header seen on every request in
// arrival order (safe for concurrent use).
func testJWKSServer(t *testing.T, tenants *tenantRecorder) *httptest.Server {
	t.Helper()
	ks := testKeySet(t)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tenants != nil {
			tenants.record(r.Header.Get("X-Tenant-ID"))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ks)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// tenantRecorder collects X-Tenant-ID header values observed by a test
// server, safe for concurrent use by multiple in-flight requests.
type tenantRecorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *tenantRecorder) record(tenant string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, tenant)
}

func (r *tenantRecorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.seen))
	copy(out, r.seen)
	return out
}

func TestFetcher_GetKey(t *testing.T) {
	ts := testJWKSServer(t, nil)

	f := NewFetcher(ts.URL, 0, nil, "")
	ctx := context.Background()

	keys, err := f.GetKey(ctx, "test-kid")
	if err != nil {
		t.Fatalf("GetKey failed: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].KeyID != "test-kid" {
		t.Errorf("expected kid test-kid, got %s", keys[0].KeyID)
	}
}

func TestFetcher_GetKey_NotFound(t *testing.T) {
	ts := testJWKSServer(t, nil)

	f := NewFetcher(ts.URL, 0, nil, "")
	ctx := context.Background()

	_, err := f.GetKey(ctx, "nonexistent")
	if err == nil {
		t.Error("expected error for nonexistent kid")
	}
}

func TestFetcher_KeySet(t *testing.T) {
	ts := testJWKSServer(t, nil)

	f := NewFetcher(ts.URL, 0, nil, "")
	ctx := context.Background()

	// Before fetch, KeySet should be nil.
	if f.KeySet("") != nil {
		t.Error("expected nil KeySet before fetch")
	}

	_, _ = f.GetKey(ctx, "test-kid")

	ks := f.KeySet("")
	if ks == nil {
		t.Fatal("expected non-nil KeySet after fetch")
	}
	if len(ks.Keys) != 1 {
		t.Errorf("expected 1 key, got %d", len(ks.Keys))
	}
}

func TestFetcher_Start(t *testing.T) {
	ts := testJWKSServer(t, nil)

	f := NewFetcher(ts.URL, 0, nil, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f.Start(ctx)
	defer f.Stop()

	// After Start, keys should be available.
	ks := f.KeySet("")
	if ks == nil {
		t.Fatal("expected keys after Start")
	}
}

// TestFetcher_Fetch_DoesNotLeakTenantAcrossCalls is a regression test for a
// tenant-claim leak: the Fetcher used to persist the unverified tenant_id
// claim from whichever call it validated most recently, and reused it as a
// fallback X-Tenant-ID header for later, unrelated calls sharing the same
// Fetcher instance. It proves that a call with no tenant in its context
// never inherits one from an earlier, unrelated call.
func TestFetcher_Fetch_DoesNotLeakTenantAcrossCalls(t *testing.T) {
	tenants := &tenantRecorder{}
	ts := testJWKSServer(t, tenants)
	f := NewFetcher(ts.URL, 0, nil, "")

	// A first call carries an unverified tenant_id claim for "tenant-1".
	if err := f.fetch(ContextWithTenantID(context.Background(), "tenant-1")); err != nil {
		t.Fatalf("first fetch failed: %v", err)
	}
	// A second, unrelated call on the SAME shared Fetcher carries no tenant
	// in its context at all. It must not inherit "tenant-1" from the first
	// call's unverified claim — the fetcher must not have persisted it.
	if err := f.fetch(context.Background()); err != nil {
		t.Fatalf("second fetch failed: %v", err)
	}
	// A third call carries a different tenant; it must see its own value,
	// not anything left over from the first call.
	if err := f.fetch(ContextWithTenantID(context.Background(), "tenant-2")); err != nil {
		t.Fatalf("third fetch failed: %v", err)
	}

	headers := tenants.all()
	if len(headers) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(headers))
	}
	if headers[0] != "tenant-1" {
		t.Fatalf("expected first request header tenant-1, got %q", headers[0])
	}
	if headers[1] != "" {
		t.Fatalf("expected no X-Tenant-ID header on second (tenant-less) request, got %q — tenant state leaked across calls", headers[1])
	}
	if headers[2] != "tenant-2" {
		t.Fatalf("expected third request header tenant-2, got %q", headers[2])
	}
}

// TestFetcher_Fetch_UsesConfiguredTenantForCallsWithoutOne is a regression
// test for the fix to TestFetcher_Fetch_DoesNotLeakTenantAcrossCalls's
// original approach: removing the leaky per-request tenantID field also
// removed ANY tenant header from background-refresh fetches (Start's
// ticker calls fetch with the plain context passed to Start, which never
// carries a per-call tenant). Against a tenant-aware JWKS endpoint, sending
// no header there could resolve to a default/wrong tenant and silently
// populate the shared, tenant-unpartitioned key cache with the wrong keys.
//
// The fix is a static, operator-configured fallback (NewFetcher's
// configuredTenantID / validator.Config.TenantID) — NOT derived from any
// request, so it can't leak the way the old removed field did — used only
// when a fetch's ctx carries no per-call tenant. This proves: (a) a
// tenant-less call (simulating background refresh) uses the configured
// fallback, and (b) a call with its own per-call tenant still uses that,
// never the configured fallback.
func TestFetcher_Fetch_UsesConfiguredTenantForCallsWithoutOne(t *testing.T) {
	tenants := &tenantRecorder{}
	ts := testJWKSServer(t, tenants)
	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")
	// This test issues two fetches for "configured-tenant" back to back;
	// disable the unrelated minFetchInterval cooldown (see
	// TestFetcher_Fetch_ThrottlesRepeatedFetchesRegardlessOfExemption)
	// so it isn't what's being exercised here.
	f.minFetchInterval = 0

	// Simulates Start's internal background-refresh call: no per-call
	// tenant in ctx, but explicitly marked as the internal refresh path
	// (see internalRefreshContext) — an ordinary tenantless request
	// context would NOT resolve to the configured tenant; see
	// TestFetcher_GetKey_TenantlessRequestNeverUsesConfiguredTenant.
	if err := f.fetch(internalRefreshContext(context.Background())); err != nil {
		t.Fatalf("first fetch failed: %v", err)
	}
	// A real, per-call request's tenant always wins over the configured
	// fallback.
	if err := f.fetch(ContextWithTenantID(context.Background(), "request-tenant")); err != nil {
		t.Fatalf("second fetch failed: %v", err)
	}
	// Another internal-refresh call again falls back to the configured
	// tenant, not whatever the previous per-call request happened to use.
	if err := f.fetch(internalRefreshContext(context.Background())); err != nil {
		t.Fatalf("third fetch failed: %v", err)
	}

	headers := tenants.all()
	if len(headers) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(headers))
	}
	if headers[0] != "configured-tenant" {
		t.Fatalf("expected first (tenant-less) request to use configured fallback, got %q", headers[0])
	}
	if headers[1] != "request-tenant" {
		t.Fatalf("expected second request to use its own per-call tenant, got %q", headers[1])
	}
	if headers[2] != "configured-tenant" {
		t.Fatalf("expected third (tenant-less) request to use configured fallback again, not %q left over from the previous call", headers[2])
	}
}

// TestFetcher_Fetch_ConcurrentCallsDoNotShareTenantState exercises the same
// shared-Fetcher-across-callers scenario as
// TestFetcher_Fetch_DoesNotLeakTenantAcrossCalls but with genuinely
// concurrent, interleaved callers: half supply a distinct unverified
// tenant_id, half supply none. With the fetcher not persisting any
// cross-call tenant state, the set of tenant headers the server observes
// must exactly match what each goroutine actually sent — no goroutine may
// observe (or cause another to observe) a tenant it didn't provide itself.
// Run with -race to also catch any reintroduced mutable shared state.
func TestFetcher_Fetch_ConcurrentCallsDoNotShareTenantState(t *testing.T) {
	tenants := &tenantRecorder{}
	ts := testJWKSServer(t, tenants)
	f := NewFetcher(ts.URL, 0, nil, "")
	// Half these goroutines share the SAME resolved tenant ("") and are
	// expected to all succeed — this test is about tenant leakage, not
	// the separate minFetchInterval cooldown (see
	// TestFetcher_Fetch_ThrottlesRepeatedFetchesRegardlessOfExemption).
	f.minFetchInterval = 0

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	expectedTenants := make(map[string]bool, n) // set of tenants SOME goroutine legitimately used
	var expMu sync.Mutex
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var ctx context.Context
			var want string
			if i%2 == 0 {
				want = fmt.Sprintf("tenant-%d", i)
				ctx = ContextWithTenantID(context.Background(), want)
			} else {
				want = ""
				ctx = context.Background()
			}
			expMu.Lock()
			expectedTenants[want] = true
			expMu.Unlock()
			if err := f.fetch(ctx); err != nil {
				errs <- fmt.Errorf("goroutine %d: fetch failed: %w", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	// The 10 goroutines sharing the SAME resolved tenant ("") may now be
	// coalesced by fetch's in-flight deduplication (see
	// Fetcher.inFlightFetches) into fewer than 10 actual network requests
	// for "" — that's the point of coalescing, not a leak — so an exact
	// total request count can no longer be asserted. What still proves
	// "no leakage" is: every observed header is a tenant some goroutine
	// actually used (never a value nobody requested), and each of the 10
	// distinct explicit tenants (never shared with another goroutine, so
	// never coalesced) appears exactly once.
	headers := tenants.all()
	if len(headers) == 0 {
		t.Fatal("expected at least 1 request")
	}
	got := make(map[string]int, len(headers))
	for _, h := range headers {
		got[h]++
	}
	expMu.Lock()
	for h := range got {
		if !expectedTenants[h] {
			t.Errorf("observed header %q that no goroutine actually requested (headers=%v) — state leaked across concurrent calls", h, headers)
		}
	}
	expMu.Unlock()
	for i := 0; i < n; i += 2 {
		want := fmt.Sprintf("tenant-%d", i)
		if got[want] != 1 {
			t.Errorf("tenant header %q: expected exactly 1 occurrence (never shared with another goroutine, so never coalesced), got %d", want, got[want])
		}
	}
	if got[""] < 1 {
		t.Error("expected at least 1 request for the untenanted (\"\") case")
	}
}

// testPerTenantJWKSServer starts a JWKS server whose response depends on
// the X-Tenant-ID header of each request: it returns a single key whose kid
// is "kid-<tenant>" (or "kid-none" if the header is absent), all signing
// with the same underlying key pair. This lets tests distinguish which
// tenant's response actually ended up in a given cache slot.
func testPerTenantJWKSServer(t *testing.T) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant := r.Header.Get("X-Tenant-ID")
		kid := "kid-none"
		if tenant != "" {
			kid = "kid-" + tenant
		}
		jwk := jose.JSONWebKey{
			Key:       key.Public(),
			KeyID:     kid,
			Algorithm: string(jose.ES256),
			Use:       "sig",
		}
		ks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ks)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// TestFetcher_GetKey_PartitionsCacheByTenant is a regression test for a
// Copilot-review finding: the cache used to be a single, tenant-unpartitioned
// *jose.JSONWebKeySet field, so a background refresh (or any fetch) for one
// tenant could populate the one shared cache with that tenant's keys, and a
// later GetKey call for an unrelated tenant would return them on a kid
// match — cross-tenant key exposure. It proves tenant A's and tenant B's
// cached keys coexist (neither evicts the other) and a GetKey call scoped
// to one tenant never resolves a kid that was only ever fetched for the
// other tenant.
func TestFetcher_GetKey_PartitionsCacheByTenant(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "")
	// This test repeatedly re-fetches tenant A and tenant B (via the
	// cross-tenant-miss-triggered refreshes below); it's about
	// partitioning, not the separate minFetchInterval cooldown.
	f.minFetchInterval = 0

	ctxA := ContextWithTenantID(context.Background(), "tenant-a")
	ctxB := ContextWithTenantID(context.Background(), "tenant-b")

	if _, err := f.GetKey(ctxA, "kid-tenant-a"); err != nil {
		t.Fatalf("GetKey for tenant A's own kid failed: %v", err)
	}
	if _, err := f.GetKey(ctxB, "kid-tenant-b"); err != nil {
		t.Fatalf("GetKey for tenant B's own kid failed: %v", err)
	}

	// Tenant A's context must never resolve tenant B's kid, and vice versa
	// — a cache hit under one tenant's slot must not satisfy a lookup
	// scoped to a different tenant.
	if _, err := f.GetKey(ctxA, "kid-tenant-b"); err == nil {
		t.Error("expected tenant A's context to NOT resolve tenant B's kid — cache is not tenant-partitioned")
	}
	if _, err := f.GetKey(ctxB, "kid-tenant-a"); err == nil {
		t.Error("expected tenant B's context to NOT resolve tenant A's kid — cache is not tenant-partitioned")
	}

	// Tenant A's own kid must still resolve afterward — proving the failed
	// cross-tenant lookups (and the refresh-on-miss they triggered) didn't
	// evict tenant A's legitimate cache entry.
	if _, err := f.GetKey(ctxA, "kid-tenant-a"); err != nil {
		t.Errorf("expected tenant A's own kid to still resolve after cross-tenant lookups, got: %v", err)
	}
	if _, err := f.GetKey(ctxB, "kid-tenant-b"); err != nil {
		t.Errorf("expected tenant B's own kid to still resolve after cross-tenant lookups, got: %v", err)
	}

	if ks := f.KeySet("tenant-a"); ks == nil || len(ks.Keys) != 1 || ks.Keys[0].KeyID != "kid-tenant-a" {
		t.Errorf("expected tenant-a's KeySet to hold exactly kid-tenant-a, got %+v", ks)
	}
	if ks := f.KeySet("tenant-b"); ks == nil || len(ks.Keys) != 1 || ks.Keys[0].KeyID != "kid-tenant-b" {
		t.Errorf("expected tenant-b's KeySet to hold exactly kid-tenant-b, got %+v", ks)
	}
}

// TestFetcher_Fetch_ConcurrentTenantsCoexistWithoutClobbering runs
// concurrent fetches for many distinct tenants on one shared Fetcher and
// proves every tenant's cache slot ends up holding exactly that tenant's
// own key — no concurrent write to the per-tenant cache map clobbers
// another tenant's entry. Run with -race to also catch any unsynchronized
// access to the map.
func TestFetcher_Fetch_ConcurrentTenantsCoexistWithoutClobbering(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "")

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tenant := fmt.Sprintf("tenant-%d", i)
			ctx := ContextWithTenantID(context.Background(), tenant)
			if err := f.fetch(ctx); err != nil {
				errs <- fmt.Errorf("tenant %s: fetch failed: %w", tenant, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	for i := 0; i < n; i++ {
		tenant := fmt.Sprintf("tenant-%d", i)
		ks := f.KeySet(tenant)
		if ks == nil || len(ks.Keys) != 1 {
			t.Fatalf("tenant %s: expected exactly 1 cached key, got %+v", tenant, ks)
		}
		wantKid := "kid-" + tenant
		if ks.Keys[0].KeyID != wantKid {
			t.Errorf("tenant %s: expected cached kid %q, got %q — cache entries clobbered each other", tenant, wantKid, ks.Keys[0].KeyID)
		}
	}
}

// TestFetcher_Fetch_BoundsTenantCacheSize is a regression test for a
// Copilot-review finding: the tenant is an unverified, attacker-influenced
// claim (see issuerRequestTenantID in the validator package), so without a
// bound an attacker sending many distinct syntactically-valid tenant values
// could grow the per-tenant cache without limit and force a fetch to the
// real JWKS endpoint for each one — memory and request-amplification DoS.
// It proves the cache never holds more than maxCachedTenants entries and
// evicts the least-recently-fetched tenant first.
func TestFetcher_Fetch_BoundsTenantCacheSize(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "")
	// This test is specifically about the LRU size bound, not the separate
	// new-tenant admission rate limiter (see TestFetcher_Fetch_*Admission*
	// below) — relax the limiter so a fast sequential burst of
	// maxCachedTenants+1 distinct tenants isn't itself throttled.
	f.admissionLimit = maxCachedTenants * 2
	f.admissionWindow = time.Hour

	// Fetch one more tenant than the cache can hold, in order, then confirm
	// the very first (least-recently-fetched) tenant was evicted while the
	// most recent maxCachedTenants remain.
	for i := 0; i < maxCachedTenants+1; i++ {
		tenant := fmt.Sprintf("tenant-%d", i)
		if err := f.fetch(ContextWithTenantID(context.Background(), tenant)); err != nil {
			t.Fatalf("tenant %s: fetch failed: %v", tenant, err)
		}
	}

	f.mu.RLock()
	cacheSize := len(f.keySets)
	lruSize := f.lru.Len()
	f.mu.RUnlock()
	if cacheSize > maxCachedTenants {
		t.Fatalf("expected cache to hold at most %d entries, got %d", maxCachedTenants, cacheSize)
	}
	if lruSize != cacheSize {
		t.Fatalf("expected LRU tracking size (%d) to match cache size (%d)", lruSize, cacheSize)
	}

	if ks := f.KeySet("tenant-0"); ks != nil {
		t.Errorf("expected the least-recently-fetched tenant (tenant-0) to have been evicted, but it is still cached: %+v", ks)
	}
	lastTenant := fmt.Sprintf("tenant-%d", maxCachedTenants)
	if ks := f.KeySet(lastTenant); ks == nil {
		t.Errorf("expected the most-recently-fetched tenant (%s) to still be cached", lastTenant)
	}
}

// TestFetcher_Fetch_RateLimitsNewTenantAdmission is a regression test for a
// second-order Copilot-review finding on the cache-size bound above:
// bounding memory alone does not bound outbound requests, since cycling
// through more tenants than the cache holds still triggers one fetch per
// distinct value and repeatedly evicts entries. It proves a previously
// uncached tenant beyond the configured admission limit is refused
// (without ever calling the JWKS endpoint for it), while re-fetching an
// already-cached tenant is never subject to that limit.
func TestFetcher_Fetch_RateLimitsNewTenantAdmission(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "")
	f.admissionShards = make([]admissionShard, 1) // single shard: exercise the total limit deterministically, not sharded fairness
	f.admissionLimit = 3
	f.admissionWindow = time.Hour // long window: no mid-test refill
	f.minFetchInterval = 0        // this test re-fetches tenant-0; unrelated to the cooldown

	for i := 0; i < 3; i++ {
		tenant := fmt.Sprintf("tenant-%d", i)
		if err := f.fetch(ContextWithTenantID(context.Background(), tenant)); err != nil {
			t.Fatalf("tenant %s: expected fetch within the admission limit to succeed, got: %v", tenant, err)
		}
	}

	// A 4th distinct, previously-uncached tenant exceeds the limit.
	if err := f.fetch(ContextWithTenantID(context.Background(), "tenant-over-limit")); err == nil {
		t.Error("expected a fetch for a new tenant beyond the admission limit to be refused")
	}

	// Re-fetching an already-cached tenant (one of the first 3) is not
	// subject to the new-tenant limit — it isn't "new".
	if err := f.fetch(ContextWithTenantID(context.Background(), "tenant-0")); err != nil {
		t.Errorf("expected re-fetching an already-cached tenant to succeed regardless of the new-tenant limit, got: %v", err)
	}
}

// TestFetcher_Fetch_ConfiguredTenantExemptFromEvictionAndAdmissionLimit
// proves the operator-configured tenant is immune to both protections
// added for the unverified, attacker-influenced tenant claim: it is never
// evicted by the bounded LRU cache to make room for other tenants, and it
// is never subject to the new-tenant admission rate limiter, regardless of
// how much unrelated tenant churn a caller (or attacker) generates.
func TestFetcher_Fetch_ConfiguredTenantExemptFromEvictionAndAdmissionLimit(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")
	f.cacheCapacity = 2
	f.admissionLimit = 2
	f.admissionWindow = time.Hour
	f.minFetchInterval = 0 // this test re-fetches the configured tenant twice; unrelated to the cooldown

	// protectedCtx simulates Start's internal refresh call: no per-call
	// tenant, explicitly marked as the internal path, so it resolves to
	// the configured tenant (see tenantForContext/internalRefreshContext).
	protectedCtx := internalRefreshContext(context.Background())
	if err := f.fetch(protectedCtx); err != nil {
		t.Fatalf("initial fetch for the configured tenant failed: %v", err)
	}

	// Exhaust both the tiny cache capacity and the admission limit with
	// unrelated tenants. Some of these are expected to be refused by the
	// admission limiter once it's exhausted — that's the point being
	// exercised, not a test failure.
	for i := 0; i < 5; i++ {
		tenant := fmt.Sprintf("attacker-tenant-%d", i)
		_ = f.fetch(ContextWithTenantID(context.Background(), tenant))
	}

	// The configured tenant's cache entry must still be there — the LRU
	// bound (cacheCapacity=2) would otherwise have evicted it long before
	// 5 unrelated tenants were admitted.
	if ks := f.KeySet("configured-tenant"); ks == nil {
		t.Fatal("expected the configured tenant's cache entry to survive unrelated tenant churn, but it was evicted")
	}

	// The configured tenant must also remain fetchable even after the
	// admission limiter above is exhausted by unrelated tenants.
	if err := f.fetch(protectedCtx); err != nil {
		t.Errorf("expected the configured tenant to remain exempt from the new-tenant admission limit, got: %v", err)
	}
}

// TestFetcher_Fetch_SpoofedTenantClaimNotExemptFromAdmissionLimit is a
// regression test for a Copilot-review finding: admitNewTenant used to
// exempt any request whose resolved tenant string equaled
// configuredTenantID, but that string is exactly what an unverified
// per-call claim can also carry — an attacker sending tenant/tenant_id
// equal to the (guessed or known) configured value got the same free pass
// as a genuine background-refresh call, bypassing the limiter entirely. It
// proves an explicit claim matching the configured tenant string is
// refused under a limit of 0, while the genuine fallback path (no per-call
// tenant at all) remains exempt under the same setting.
func TestFetcher_Fetch_SpoofedTenantClaimNotExemptFromAdmissionLimit(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")
	f.admissionLimit = 0 // refuse every non-fallback admission outright
	f.admissionWindow = time.Hour

	spoofedCtx := ContextWithTenantID(context.Background(), "configured-tenant")
	if err := f.fetch(spoofedCtx); err == nil {
		t.Error("expected an explicit claim matching the configured tenant string to be subject to the admission limit, not exempt")
	}

	if err := f.fetch(internalRefreshContext(context.Background())); err != nil {
		t.Errorf("expected the genuine fallback path (Start's internal refresh) to remain exempt from the admission limit, got: %v", err)
	}
}

// TestFetcher_Fetch_SpoofedTenantClaimDoesNotGetEvictionProtection is the
// eviction-side counterpart of the admission-bypass regression test above:
// it proves a cache slot is marked eviction-protected only when it was
// actually created by a genuine fallback-path fetch, never merely because
// its tenant string happens to equal the configured tenant. It simulates
// the worst case — an attacker's spoofed claim reaching the fetcher
// *before* any genuine background refresh ever does — and confirms the
// resulting entry is still evicted like any other once capacity is
// exceeded.
func TestFetcher_Fetch_SpoofedTenantClaimDoesNotGetEvictionProtection(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")
	f.cacheCapacity = 2
	f.admissionLimit = 10
	f.admissionWindow = time.Hour

	// An attacker's explicit claim reaches the fetcher first, with a
	// string value that happens to match the operator's configured
	// tenant — no genuine fallback fetch has happened yet.
	spoofedCtx := ContextWithTenantID(context.Background(), "configured-tenant")
	if err := f.fetch(spoofedCtx); err != nil {
		t.Fatalf("spoofed fetch failed: %v", err)
	}

	// Fill the rest of the small cache with unrelated tenants to force
	// eviction pressure once capacity is exceeded.
	if err := f.fetch(ContextWithTenantID(context.Background(), "other-tenant")); err != nil {
		t.Fatalf("other-tenant fetch failed: %v", err)
	}
	if err := f.fetch(ContextWithTenantID(context.Background(), "third-tenant")); err != nil {
		t.Fatalf("third-tenant fetch failed: %v", err)
	}

	// The spoofed entry was never created via the genuine fallback path,
	// so it must be evictable like any other non-protected entry — not
	// treated as protected merely because its string matches
	// configuredTenantID.
	if ks := f.KeySet("configured-tenant"); ks != nil {
		t.Error("expected the spoofed entry (created by an explicit claim, not the fallback path) to be evictable, but it survived as if protected")
	}
}

// TestFetcher_Fetch_ThrottlesRepeatedFetchesRegardlessOfExemption is a
// regression test for two related Copilot-review findings: bounding
// tenant *admission* (maxCachedTenants, admitNewTenant) does not bound
// refetch *rate* for a tenant that's already admitted. Neither the
// viaFallback exemption nor the "already cached" exemption in
// admitNewTenant say anything about how often GetKey's kid-miss path may
// re-trigger a fetch for the SAME tenant — and the kid is itself
// unverified and attacker-controlled, independent of tenant identity or
// admission status. It proves that once a tenant slot exists (the
// protected/fallback one, or an ordinary already-cached one), a rapid
// repeat fetch attempt for that same tenant is throttled.
func TestFetcher_Fetch_ThrottlesRepeatedFetchesRegardlessOfExemption(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")
	f.minFetchInterval = time.Hour // long window: no mid-test refill

	// First fetch for the protected/fallback tenant succeeds and creates
	// its LRU entry.
	if err := f.fetch(context.Background()); err != nil {
		t.Fatalf("initial fallback fetch failed: %v", err)
	}
	// A second attempt for the SAME tenant shortly after — simulating a
	// kid-miss-driven refetch — must be throttled, not silently exempted
	// just because this tenant is the protected/fallback one.
	if err := f.fetch(context.Background()); err == nil {
		t.Error("expected a rapid repeat fetch for the protected/fallback tenant to be throttled by minFetchInterval")
	}

	// The same protection applies to an ordinary, already-cached explicit
	// tenant — the "cached" exemption in admitNewTenant is not a license
	// to refetch it as fast as requests arrive.
	if err := f.fetch(ContextWithTenantID(context.Background(), "established-tenant")); err != nil {
		t.Fatalf("initial fetch for established-tenant failed: %v", err)
	}
	if err := f.fetch(ContextWithTenantID(context.Background(), "established-tenant")); err == nil {
		t.Error("expected a rapid repeat fetch for an already-cached tenant to be throttled by minFetchInterval")
	}
}

// TestFetcher_GetKey_ThrottlesRepeatedRefreshOnKidMiss is the GetKey-level
// counterpart of the fetch-throttling test above, exercising the actual
// attack path a Copilot review described: an attacker sending requests
// with no (or an invalidated) tenant claim resolves via the very same
// fallback path a genuine background refresh uses, and GetKey calls fetch
// on every single kid-miss. Without a cooldown, repeatedly sending
// distinct, nonexistent kid values would force a fresh outbound JWKS
// fetch on every single request. It proves that after the first
// kid-miss-triggered fetch, a second kid-miss for the same tenant shortly
// after never reaches the network at all.
func TestFetcher_GetKey_ThrottlesRepeatedRefreshOnKidMiss(t *testing.T) {
	var reqCount int32
	ks := testKeySet(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reqCount, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ks)
	}))
	t.Cleanup(ts.Close)

	f := NewFetcher(ts.URL, 0, nil, "")
	f.minFetchInterval = time.Hour

	ctx := context.Background() // no per-call tenant: the common, untenanted case

	if _, err := f.GetKey(ctx, "nonexistent-kid-1"); err == nil {
		t.Fatal("expected an error for a kid that doesn't exist in the JWKS")
	}
	if _, err := f.GetKey(ctx, "nonexistent-kid-2"); err == nil {
		t.Fatal("expected the second, rapid kid-miss lookup to also fail (throttled)")
	}

	if got := atomic.LoadInt32(&reqCount); got != 1 {
		t.Errorf("expected exactly 1 outbound JWKS request across both kid-miss lookups (the second should have been throttled before reaching the network), got %d", got)
	}
}

// TestFetcher_Fetch_UpgradesExistingSlotToProtectedOnGenuineFallback is a
// regression test for a Copilot-review finding: touchTenantLocked's
// existing-entry branch used to only move the LRU node to the front,
// discarding viaFallback — so a slot an attacker's spoofed claim created
// first (protected=false) stayed unprotected forever, even once a genuine
// fallback fetch later claimed the very same tenant string. Unrelated
// tenant churn could then evict the operator-configured slot despite the
// documented exemption. It proves the slot IS upgraded to protected once
// a genuine fallback fetch reuses it, and survives eviction pressure
// afterward.
func TestFetcher_Fetch_UpgradesExistingSlotToProtectedOnGenuineFallback(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")
	f.cacheCapacity = 2
	f.admissionLimit = 10
	f.admissionWindow = time.Hour
	f.minFetchInterval = 0 // this test deliberately re-fetches the same tenant string

	// An attacker's explicit claim reaches the fetcher first — creates an
	// UNPROTECTED entry for "configured-tenant".
	spoofedCtx := ContextWithTenantID(context.Background(), "configured-tenant")
	if err := f.fetch(spoofedCtx); err != nil {
		t.Fatalf("spoofed fetch failed: %v", err)
	}

	// A genuine fallback fetch (e.g. Start's internal refresh) later
	// claims the SAME tenant string — this must upgrade the existing
	// entry to protected.
	if err := f.fetch(internalRefreshContext(context.Background())); err != nil {
		t.Fatalf("genuine fallback fetch failed: %v", err)
	}

	// Fill the rest of the small cache with an unrelated tenant, then add
	// one more to force eviction pressure.
	if err := f.fetch(ContextWithTenantID(context.Background(), "other-tenant")); err != nil {
		t.Fatalf("other-tenant fetch failed: %v", err)
	}
	if err := f.fetch(ContextWithTenantID(context.Background(), "third-tenant")); err != nil {
		t.Fatalf("third-tenant fetch failed: %v", err)
	}

	// The now-protected "configured-tenant" slot must have survived —
	// "other-tenant" (the only remaining non-protected entry) should have
	// been evicted instead.
	if ks := f.KeySet("configured-tenant"); ks == nil {
		t.Error("expected the configured tenant's slot to survive after being upgraded to protected by a genuine fallback fetch, but it was evicted")
	}
}

// TestFetcher_GetKey_TenantlessRequestNeverUsesConfiguredTenant is a
// regression test for a Copilot-review finding: Config.TenantID (the
// static fallback) is documented as being for Start's internal background
// refresh only, but tenantForContext used to apply it to ANY call whose
// ctx carried no per-call tenant — including ordinary, external,
// request-driven GetKey lookups whose token simply has no tenant claim at
// all. That could silently route a genuinely tenantless request to the
// WRONG tenant's JWKS slot and header. It proves an ordinary GetKey call
// with no per-call tenant resolves to the plain untenanted ("") slot and
// sends no X-Tenant-ID header, never the configured tenant's, even with a
// configured tenant set.
func TestFetcher_GetKey_TenantlessRequestNeverUsesConfiguredTenant(t *testing.T) {
	tenants := &tenantRecorder{}
	ts := testJWKSServer(t, tenants)
	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")

	// An ordinary request-driven GetKey call with no per-call tenant — NOT
	// Start's internal refresh (see internalRefreshContext).
	if _, err := f.GetKey(context.Background(), "test-kid"); err != nil {
		t.Fatalf("GetKey failed: %v", err)
	}

	headers := tenants.all()
	if len(headers) != 1 {
		t.Fatalf("expected 1 request, got %d", len(headers))
	}
	if headers[0] != "" {
		t.Errorf("expected an ordinary tenantless request to send no X-Tenant-ID header, got %q (misrouted to the configured tenant)", headers[0])
	}

	if ks := f.KeySet("configured-tenant"); ks != nil {
		t.Error("expected the configured tenant's slot to remain untouched by an ordinary tenantless request")
	}
	if ks := f.KeySet(""); ks == nil {
		t.Error("expected the ordinary tenantless request to populate the plain \"\" slot instead")
	}
}

// TestFetcher_CommitFetchResult_DiscardsStaleGenerations is a regression
// test for a Copilot-review finding: fetch's HTTP round-trip runs without
// holding f.mu, so a slow response could otherwise resurrect an evicted
// entry (with no corresponding LRU node, breaking the cacheCapacity
// bound) or overwrite a newer attempt's fresher keys with an older,
// superseded one's stale response. It exercises commitFetchResultLocked
// directly to prove: (a) a response for a tenant whose slot doesn't exist
// (never admitted, or already evicted) is discarded, never resurrecting
// keySets without a corresponding LRU entry; and (b) a response carrying
// an outdated generation (superseded by a newer, already-admitted attempt
// for the same tenant) is discarded rather than overwriting the newer
// attempt's keys.
func TestFetcher_CommitFetchResult_DiscardsStaleGenerations(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "")
	f.minFetchInterval = 0

	staleKS := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "stale-key"}}}
	freshKS := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "fresh-key"}}}

	// (a) A response for a tenant with no LRU entry at all must be
	// discarded, not resurrected into keySets.
	f.mu.Lock()
	f.commitFetchResultLocked("never-admitted-tenant", fetchAttempt{incarnation: 1, seq: 1}, staleKS)
	f.mu.Unlock()
	if ks := f.KeySet("never-admitted-tenant"); ks != nil {
		t.Error("expected a response for a tenant with no LRU entry to be discarded, not resurrected into keySets")
	}

	// (b) Simulate two attempts for the same tenant: an older one whose
	// response arrives late, after a newer attempt has already been
	// admitted and committed its own, fresher response.
	f.mu.Lock()
	_, olderAttempt := f.touchTenantLocked("race-tenant", false)
	f.mu.Unlock()

	f.mu.Lock()
	_, newerAttempt := f.touchTenantLocked("race-tenant", false)
	f.mu.Unlock()
	if newerAttempt == olderAttempt {
		t.Fatalf("expected two distinct attempts for the same tenant to get different fetchAttempt values, both got %+v", olderAttempt)
	}

	// The newer attempt's response arrives and commits first.
	f.mu.Lock()
	f.commitFetchResultLocked("race-tenant", newerAttempt, freshKS)
	f.mu.Unlock()

	// The OLDER attempt's response arrives late and must be discarded,
	// not overwrite the fresher keys.
	f.mu.Lock()
	f.commitFetchResultLocked("race-tenant", olderAttempt, staleKS)
	f.mu.Unlock()

	ks := f.KeySet("race-tenant")
	if ks == nil || len(ks.Keys) != 1 || ks.Keys[0].KeyID != "fresh-key" {
		t.Errorf("expected the newer attempt's keys to survive a stale, older attempt's late response, got %+v", ks)
	}
}

// TestFetcher_CommitFetchResult_OlderAttemptStillCommitsIfNewerNeverDid is
// a regression test for a Copilot-review finding: an earlier version
// compared against the last ATTEMPTED (admitted) seq rather than the last
// COMMITTED one. fetch's HTTP round-trip runs without holding f.mu, so a
// slower attempt can still be in flight when a later attempt for the same
// tenant is admitted; if that later attempt then fails (network error,
// non-200, etc.) it never calls commitFetchResultLocked at all. The
// earlier, slower attempt's eventual SUCCESS must not be discarded just
// because a newer attempt was merely admitted and then failed — only an
// attempt whose response actually landed should be able to supersede an
// older one. It proves an older attempt still commits successfully when
// no newer attempt for the same tenant has actually committed.
func TestFetcher_CommitFetchResult_OlderAttemptStillCommitsIfNewerNeverDid(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "")
	f.minFetchInterval = 0

	f.mu.Lock()
	_, olderAttempt := f.touchTenantLocked("slow-tenant", false)
	f.mu.Unlock()

	// A second attempt is admitted (e.g. another request's kid-miss
	// arrives before the first, slow fetch returns) but its HTTP request
	// fails — fetch would never call commitFetchResultLocked for it at
	// all, so nothing commits for this attempt.
	f.mu.Lock()
	_, _ = f.touchTenantLocked("slow-tenant", false)
	f.mu.Unlock()

	// The first, slower attempt finally succeeds. It must still be able
	// to commit — nothing newer has actually landed.
	successKS := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "success-key"}}}
	f.mu.Lock()
	f.commitFetchResultLocked("slow-tenant", olderAttempt, successKS)
	f.mu.Unlock()

	ks := f.KeySet("slow-tenant")
	if ks == nil || len(ks.Keys) != 1 || ks.Keys[0].KeyID != "success-key" {
		t.Errorf("expected the older attempt's successful response to commit since no newer attempt ever did, got %+v", ks)
	}
}

// TestFetcher_CommitFetchResult_GenerationsUniqueAcrossEvictionAndReadmission
// is a regression test for a Copilot-review finding on the generation
// mechanism itself: an earlier version reset a tenant's generation
// counter to 1 whenever its slot was newly created — including when it
// was RE-created after being evicted. A stale, still-in-flight fetch from
// BEFORE the eviction could then coincidentally carry the exact same
// generation number as a fresh (re-)admission afterward, letting
// commitFetchResultLocked mistake the stale response for current and
// overwrite fresher keys. It proves a generation captured BEFORE a
// tenant's eviction is never reused by a later re-admission of the same
// tenant, and that the stale response is correctly discarded.
func TestFetcher_CommitFetchResult_GenerationsUniqueAcrossEvictionAndReadmission(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "")
	f.cacheCapacity = 1
	f.minFetchInterval = 0
	f.admissionLimit = 100 // this test is about generation uniqueness, not admission limits

	// Admit "victim-tenant" and capture its attempt — simulating a slow
	// fetch that's still in flight (attempt captured, response not yet
	// committed).
	f.mu.Lock()
	_, staleAttempt := f.touchTenantLocked("victim-tenant", false)
	f.mu.Unlock()

	// Evict "victim-tenant" by admitting a different tenant into a cache
	// with capacity 1.
	f.mu.Lock()
	_, _ = f.touchTenantLocked("other-tenant", false)
	f.mu.Unlock()
	if ks := f.KeySet("victim-tenant"); ks != nil {
		t.Fatal("expected victim-tenant to have been evicted to make room")
	}

	// Re-admit "victim-tenant" — e.g. a fresh, legitimate request for it
	// arrives — and let its own fetch commit first.
	f.mu.Lock()
	_, freshAttempt := f.touchTenantLocked("victim-tenant", false)
	f.mu.Unlock()
	if freshAttempt.incarnation == staleAttempt.incarnation {
		t.Fatalf("expected the re-admitted tenant's incarnation (%d) to differ from the stale, pre-eviction one (%d)", freshAttempt.incarnation, staleAttempt.incarnation)
	}

	freshKS := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "fresh-key"}}}
	f.mu.Lock()
	f.commitFetchResultLocked("victim-tenant", freshAttempt, freshKS)
	f.mu.Unlock()

	// The stale, pre-eviction fetch (captured staleAttempt) finally
	// "returns" and must not be mistaken for current.
	staleKS := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "stale-key"}}}
	f.mu.Lock()
	f.commitFetchResultLocked("victim-tenant", staleAttempt, staleKS)
	f.mu.Unlock()

	ks := f.KeySet("victim-tenant")
	if ks == nil || len(ks.Keys) != 1 || ks.Keys[0].KeyID != "fresh-key" {
		t.Errorf("expected the fresh (re-admitted) generation's keys to survive a stale pre-eviction generation's late response, got %+v", ks)
	}
}

// TestFetcher_Fetch_AdmissionChargedAtomicallyUnderConcurrentChurn is a
// regression test for a "previously missed" Copilot-review finding: an
// earlier version of admission control read "is this tenant cached" via
// a separate lock acquisition that was released before touchTenantLocked
// ran — a concurrent eviction between those two steps could let a
// re-admission through without ever consuming the admission budget.
// touchTenantLocked now decides cache presence, admission charging, and
// eviction/creation all under one continuously-held lock, so the total
// number of admissions can never exceed admissionLimit, no matter how
// much concurrent churn (many distinct tenants racing for a
// deliberately tiny cache capacity, forcing constant eviction) is thrown
// at it. Run with -race; this asserts an exact invariant (not a
// probabilistic reproduction of the old race), so it holds deterministically
// on the fixed code regardless of scheduling.
func TestFetcher_Fetch_AdmissionChargedAtomicallyUnderConcurrentChurn(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "")
	f.cacheCapacity = 1                           // forces eviction on every new tenant admitted
	f.admissionShards = make([]admissionShard, 1) // single shard: this test exercises the total admission budget, not sharded fairness
	f.admissionLimit = 5
	f.admissionWindow = time.Hour
	f.minFetchInterval = 0

	// Under this deliberately extreme churn (cacheCapacity=1, 50 racing
	// distinct tenants), many individual fetch() calls legitimately fail
	// even after being charged once: their slot gets evicted before
	// commit, their bounded retry re-admits, and that retry can itself be
	// refused once the shared budget is exhausted — the budget correctly
	// applying to retries too, not a bug. So "count successful calls" is
	// no longer a valid proxy for "count admission charges"; the actual
	// invariant this test cares about — the shard's charge count never
	// exceeds its limit, no matter how much concurrent churn hits it — is
	// checked directly instead.
	const n = 50
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tenant := fmt.Sprintf("tenant-%d", i)
			_ = f.fetch(ContextWithTenantID(context.Background(), tenant))
		}(i)
	}
	wg.Wait()

	f.mu.RLock()
	shardCount := f.admissionShards[0].count
	f.mu.RUnlock()
	if shardCount > f.admissionLimit {
		t.Errorf("expected the admission shard's charge count to never exceed its limit (%d) despite concurrent churn, got %d — admission budget was bypassed", f.admissionLimit, shardCount)
	}
}

// TestFetcher_Fetch_RejectsAdmissionWhenNothingEvictable is a regression
// test for a Copilot-review finding: with cacheCapacity == 1 and the
// cache's sole entry being the protected (fallback) tenant, an admission
// attempt for a different, non-protected tenant used to still create a
// new slot even though nothing could be evicted to make room — silently
// growing the cache past cacheCapacity. It proves such an admission is
// now refused instead, and that the admission-budget charge for the
// refused attempt is rolled back (not permanently consumed).
func TestFetcher_Fetch_RejectsAdmissionWhenNothingEvictable(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")
	f.cacheCapacity = 1
	f.admissionLimit = 5
	f.admissionWindow = time.Hour
	f.minFetchInterval = 0

	// Populate the sole slot with the protected/fallback tenant.
	if err := f.fetch(internalRefreshContext(context.Background())); err != nil {
		t.Fatalf("initial fallback fetch failed: %v", err)
	}

	// A different tenant now has nothing to evict — the only entry is
	// protected. This admission must be refused, and the cache must stay
	// at exactly 1 entry.
	if err := f.fetch(ContextWithTenantID(context.Background(), "other-tenant")); err == nil {
		t.Error("expected admission to be refused when no evictable entry exists, but it succeeded")
	}
	if ks := f.KeySet("other-tenant"); ks != nil {
		t.Error("expected the refused tenant to have no cache entry")
	}
	if ks := f.KeySet("configured-tenant"); ks == nil {
		t.Error("expected the protected tenant's entry to remain")
	}

	f.mu.RLock()
	cacheSize := len(f.keySets)
	f.mu.RUnlock()
	if cacheSize != 1 {
		t.Errorf("expected the cache to still hold exactly 1 entry (cacheCapacity), got %d", cacheSize)
	}

	// The refused attempt's admission-budget charge must have been rolled
	// back, not permanently consumed. Simplest direct check: the specific
	// shard "other-tenant" hashes into is back to a count of 0.
	f.mu.RLock()
	shardCount := f.admissionShards[f.admissionShardIndex("other-tenant")].count
	f.mu.RUnlock()
	if shardCount != 0 {
		t.Errorf("expected the refused admission's budget charge to be rolled back to 0, got %d", shardCount)
	}
}

// TestFetcher_Fetch_ThrottledFallbackStillUpgradesProtection is a
// regression test for a Copilot-review finding: the protected-upgrade
// logic in touchTenantLocked used to run AFTER the minFetchInterval
// cooldown check, so a genuine fallback attempt arriving within the
// cooldown window of an earlier, spoofed-claim-created slot was throttled
// before it ever got to mark that slot protected — leaving it evictable
// until some later, untethered fallback attempt happened to land outside
// the cooldown window. It proves a throttled fallback attempt still
// upgrades the slot to protected, even though the attempt itself is
// refused (no network call happens for it).
func TestFetcher_Fetch_ThrottledFallbackStillUpgradesProtection(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")
	f.cacheCapacity = 2
	f.admissionLimit = 10
	f.admissionWindow = time.Hour
	f.minFetchInterval = time.Hour // long cooldown: the second call below is deliberately throttled

	// An attacker's explicit claim reaches the fetcher first — creates an
	// UNPROTECTED entry for "configured-tenant".
	spoofedCtx := ContextWithTenantID(context.Background(), "configured-tenant")
	if err := f.fetch(spoofedCtx); err != nil {
		t.Fatalf("spoofed fetch failed: %v", err)
	}

	// A genuine fallback attempt arrives within the cooldown window and
	// is throttled (no network call) — but it must still upgrade the slot
	// to protected.
	if err := f.fetch(internalRefreshContext(context.Background())); err == nil {
		t.Fatal("expected the fallback attempt within the cooldown window to be throttled")
	}

	// Fill the rest of the small cache with an unrelated tenant, then add
	// one more to force eviction pressure.
	if err := f.fetch(ContextWithTenantID(context.Background(), "other-tenant")); err != nil {
		t.Fatalf("other-tenant fetch failed: %v", err)
	}
	if err := f.fetch(ContextWithTenantID(context.Background(), "third-tenant")); err != nil {
		t.Fatalf("third-tenant fetch failed: %v", err)
	}

	// The now-protected "configured-tenant" slot must have survived even
	// though the fallback attempt that upgraded it was itself throttled —
	// "other-tenant" (the only non-protected entry left) should have been
	// evicted instead.
	if ks := f.KeySet("configured-tenant"); ks == nil {
		t.Error("expected the configured tenant's slot to survive eviction pressure after being upgraded to protected by a THROTTLED fallback attempt, but it was evicted")
	}
}

// TestFetcher_GetKey_ConcurrentCacheMissesCoalesceInsteadOfFailing is a
// regression test for a Copilot-review finding: the minFetchInterval
// cooldown made concurrent cache-miss lookups for the SAME tenant fail
// spuriously. The first GetKey call creates the tenant slot and starts
// the (slow) HTTP fetch; any other concurrent call for the same
// tenant/kid used to see the slot already exists, get throttled by
// touchTenantLocked, and return an error immediately without ever
// rechecking the cache — even though the first call's in-flight fetch
// was about to populate exactly the keys it needed (e.g. right after a
// cold start or a key rotation, when many requests arrive at once). It
// proves many concurrent GetKey calls for the same tenant hitting a cold
// cache simultaneously all succeed, coalesced onto the single in-flight
// fetch rather than each independently risking the cooldown.
func TestFetcher_GetKey_ConcurrentCacheMissesCoalesceInsteadOfFailing(t *testing.T) {
	ks := testKeySet(t)
	var reqCount int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reqCount, 1)
		time.Sleep(50 * time.Millisecond) // widen the race window so concurrent callers reliably overlap
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ks)
	}))
	t.Cleanup(ts.Close)

	f := NewFetcher(ts.URL, 0, nil, "")
	f.minFetchInterval = time.Hour // deliberately long: without coalescing, every follower would be throttled

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.GetKey(context.Background(), "test-kid"); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("expected concurrent cache-miss lookups to succeed via coalescing, got: %v", err)
	}

	if got := atomic.LoadInt32(&reqCount); got == 0 {
		t.Error("expected at least 1 outbound JWKS request")
	}
}

// TestFetcher_Fetch_FollowerHonorsContextCancellation is a regression test
// for a Copilot-review finding: a follower joining an in-flight fetch (see
// fetch's coalescing) used to wait unconditionally on the leader's
// channel, never observing its own context's cancellation. If the leader
// were stuck on a stalled JWKS endpoint, a canceled follower would block
// until the unrelated leader finished, letting goroutines accumulate and
// defeating request deadlines. It proves a follower whose context is
// already canceled returns promptly with the context error instead of
// waiting for a slow leader.
func TestFetcher_Fetch_FollowerHonorsContextCancellation(t *testing.T) {
	ks := testKeySet(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond) // wide enough for the follower to reliably join, then cancel
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ks)
	}))
	t.Cleanup(ts.Close)

	f := NewFetcher(ts.URL, 0, nil, "")

	leaderDone := make(chan error, 1)
	go func() {
		leaderDone <- f.fetch(context.Background())
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		f.mu.Lock()
		_, inFlight := f.inFlightFetches[""]
		f.mu.Unlock()
		if inFlight {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the leader fetch to register as in-flight")
		}
		time.Sleep(time.Millisecond)
	}

	followerCtx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() { done <- f.fetch(followerCtx) }()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("expected the follower to return context.Canceled, got: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("follower did not honor its own context cancellation and blocked on the stalled leader")
	}

	if err := <-leaderDone; err != nil {
		t.Fatalf("leader fetch failed: %v", err)
	}
}

// TestFetcher_Fetch_CoalescedFallbackStillUpgradesProtection is a
// regression test for a Copilot-review finding: a genuine fallback call
// (e.g. Start's ticker) that joins an in-flight fetch as a follower (see
// fetch's coalescing) used to skip touchTenantLocked entirely — including
// its protected-upgrade logic — since a follower doesn't perform admission
// or the network round-trip itself. A slot an attacker's spoofed claim
// created and is currently (slowly) fetching could therefore stay
// unprotected even though the fallback path genuinely ran concurrently
// with it. It proves a fallback call joining as a follower still upgrades
// the slot to protected, which then survives subsequent eviction
// pressure.
func TestFetcher_Fetch_CoalescedFallbackStillUpgradesProtection(t *testing.T) {
	ks := testKeySet(t)
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ks)
	}))
	t.Cleanup(ts.Close)

	f := NewFetcher(ts.URL, 0, nil, "configured-tenant")
	f.cacheCapacity = 2
	f.admissionLimit = 10
	f.admissionWindow = time.Hour
	f.minFetchInterval = 0

	// An attacker's explicit claim becomes the leader for
	// "configured-tenant" — a slow request, still in flight.
	leaderDone := make(chan error, 1)
	go func() {
		leaderDone <- f.fetch(ContextWithTenantID(context.Background(), "configured-tenant"))
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		f.mu.Lock()
		_, inFlight := f.inFlightFetches["configured-tenant"]
		f.mu.Unlock()
		if inFlight {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the leader fetch to register as in-flight")
		}
		time.Sleep(time.Millisecond)
	}

	// A genuine fallback call joins as a follower while the spoofed
	// claim's fetch is still in flight.
	followerDone := make(chan error, 1)
	go func() {
		followerDone <- f.fetch(internalRefreshContext(context.Background()))
	}()
	time.Sleep(50 * time.Millisecond) // let the follower observe in-flight and apply the upgrade

	close(release)
	if err := <-leaderDone; err != nil {
		t.Fatalf("leader fetch failed: %v", err)
	}
	if err := <-followerDone; err != nil {
		t.Fatalf("coalesced fallback fetch failed: %v", err)
	}

	// Fill the rest of the small cache with unrelated tenants to force
	// eviction pressure.
	if err := f.fetch(ContextWithTenantID(context.Background(), "other-tenant")); err != nil {
		t.Fatalf("other-tenant fetch failed: %v", err)
	}
	if err := f.fetch(ContextWithTenantID(context.Background(), "third-tenant")); err != nil {
		t.Fatalf("third-tenant fetch failed: %v", err)
	}

	if ks := f.KeySet("configured-tenant"); ks == nil {
		t.Error("expected the configured tenant's slot to survive eviction pressure after being upgraded to protected by a COALESCED fallback call, but it was evicted")
	}
}

// TestFetcher_Fetch_AdmissionShardingIsolatesFloodedTenants is a
// regression test for a Copilot-review finding: a single, global
// admission counter shared by every non-fallback tenant let a flood of
// distinct unverified tenant claims exhaust the entire new-tenant
// admission budget, starving a legitimate, never-before-seen tenant that
// had not itself exceeded any limit. It proves that exhausting one
// admission shard (see admissionShardIndex) does not affect a distinct
// tenant hashing into a different shard, while a second distinct tenant
// hashing into the SAME (exhausted) shard is still correctly refused.
func TestFetcher_Fetch_AdmissionShardingIsolatesFloodedTenants(t *testing.T) {
	ts := testPerTenantJWKSServer(t)
	f := NewFetcher(ts.URL, 0, nil, "")
	f.admissionShards = make([]admissionShard, 2)
	f.admissionLimit = 1
	f.admissionWindow = time.Hour
	f.minFetchInterval = 0

	// Find two tenant strings that hash to different shards, and a third
	// that hashes to the SAME shard as the first.
	var shard0Tenant, shard0Tenant2, shard1Tenant string
	for i := 0; shard0Tenant == "" || shard0Tenant2 == "" || shard1Tenant == ""; i++ {
		if i > 10000 {
			t.Fatal("could not find tenant strings covering both shards")
		}
		tenant := fmt.Sprintf("tenant-%d", i)
		switch f.admissionShardIndex(tenant) {
		case 0:
			if shard0Tenant == "" {
				shard0Tenant = tenant
			} else if shard0Tenant2 == "" {
				shard0Tenant2 = tenant
			}
		case 1:
			if shard1Tenant == "" {
				shard1Tenant = tenant
			}
		}
	}

	// Exhaust shard 0's budget (limit 1) with the first tenant.
	if err := f.fetch(ContextWithTenantID(context.Background(), shard0Tenant)); err != nil {
		t.Fatalf("first admission into shard 0 failed: %v", err)
	}

	// A second, distinct tenant hashing into the SAME (now exhausted)
	// shard must be refused.
	if err := f.fetch(ContextWithTenantID(context.Background(), shard0Tenant2)); err == nil {
		t.Error("expected a second distinct tenant hashing to the same, exhausted shard to be refused")
	}

	// A tenant hashing into the OTHER shard must be entirely unaffected
	// by shard 0's exhaustion — this is the fairness property sharding
	// provides over a single shared counter.
	if err := f.fetch(ContextWithTenantID(context.Background(), shard1Tenant)); err != nil {
		t.Errorf("expected a tenant hashing to a different shard to remain unaffected by shard 0's exhaustion, got: %v", err)
	}
}

// TestFetcher_Fetch_RetriesWhenOwnSlotEvictedWhileInFlight is a regression
// test for a previously-missed Copilot-review finding: fetch's HTTP
// round-trip runs without holding f.mu, so a tenant's own slot can be
// evicted by an UNRELATED admission while its fetch is still in flight.
// commitFetchResultLocked correctly discards the resulting response as
// stale (see commitDiscardedEvicted), but without a retry the caller
// would see a spurious "no keys available" failure despite the fetch
// having actually succeeded over the network. It proves the fetch
// transparently retries — re-admitting the tenant fresh — and succeeds.
func TestFetcher_Fetch_RetriesWhenOwnSlotEvictedWhileInFlight(t *testing.T) {
	ks := testKeySet(t)
	release := make(chan struct{})
	arrived := make(chan struct{})
	var reqCount int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hold only victim-tenant's FIRST request (its original attempt)
		// open. Chosen by tenant, not by arrival order: the victim's fetch
		// registers as in flight before its request reaches the server, so
		// the evictor's request can arrive first. reqCount counts the
		// victim's requests.
		if r.Header.Get("X-Tenant-ID") == "victim-tenant" && atomic.AddInt32(&reqCount, 1) == 1 {
			close(arrived)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ks)
	}))
	t.Cleanup(ts.Close)
	// Whatever way the test ends, the held request is let go before
	// ts.Close (cleanups run last-registered first), which waits for it.
	var releaseOnce sync.Once
	releaseHeld := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseHeld)

	f := NewFetcher(ts.URL, 0, nil, "")
	f.cacheCapacity = 1 // any other admission evicts victim-tenant's sole slot
	f.admissionLimit = 10
	f.admissionWindow = time.Hour
	f.minFetchInterval = 0

	victimDone := make(chan error, 1)
	go func() {
		victimDone <- f.fetch(ContextWithTenantID(context.Background(), "victim-tenant"))
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		f.mu.Lock()
		_, inFlight := f.inFlightFetches["victim-tenant"]
		f.mu.Unlock()
		if inFlight {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for victim-tenant's fetch to register as in-flight")
		}
		time.Sleep(time.Millisecond)
	}

	// The victim's request has reached the server, so its slot is admitted
	// and its response is still to come: only now does an eviction land
	// "while in flight". (In flight is registered before admission.)
	select {
	case <-arrived:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for victim-tenant's request to reach the server")
	}

	// Admit an unrelated tenant — with cacheCapacity=1, this evicts
	// victim-tenant's slot while its own fetch is still in flight.
	if err := f.fetch(ContextWithTenantID(context.Background(), "evictor-tenant")); err != nil {
		t.Fatalf("evictor-tenant fetch failed: %v", err)
	}
	if ks := f.KeySet("victim-tenant"); ks != nil {
		t.Fatal("expected victim-tenant to have been evicted while its own fetch was in flight")
	}

	// Release victim-tenant's held response — it must retry and succeed,
	// not return a spurious error.
	releaseHeld()
	if err := <-victimDone; err != nil {
		t.Errorf("expected victim-tenant's fetch to succeed via retry after its slot was evicted mid-flight, got: %v", err)
	}
	if ks := f.KeySet("victim-tenant"); ks == nil {
		t.Error("expected victim-tenant's keys to be present in the cache after the retry committed")
	}
	// The discarded response was followed by a second request: the retry.
	if got := atomic.LoadInt32(&reqCount); got != 2 {
		t.Errorf("victim-tenant made %d requests, want 2 (the original and the retry)", got)
	}
}

// rolloverJWKS is the test ES256 key next to keys of kinds go-jose does not
// support, as an authorization server publishes them while it introduces a
// new algorithm.
func rolloverJWKS(t *testing.T, extra ...string) []byte {
	t.Helper()
	current, err := json.Marshal(testKeySet(t).Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	keys := append([]string{
		`{"kty":"AKP","kid":"pq","alg":"SLH-DSA-SHA2-128s","pub":"AAAA"}`,
		`{"kty":"OKP","kid":"ed448","crv":"Ed448","x":"AAAA"}`,
		string(current),
		`{"kty":"EC","kid":"bp","crv":"BP-384","x":"AAAA","y":"AAAA"}`,
		`{"kty":"future","kid":"unknown"}`,
	}, extra...)
	return []byte(`{"keys":[` + strings.Join(keys, ",") + `]}`)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// skippedKinds lists "kid: reason" for each skipped key.
func skippedKinds(skipped []skippedKey) string {
	parts := make([]string, len(skipped))
	for i, s := range skipped {
		parts[i] = s.kid + ": " + s.reason
	}
	return strings.Join(parts, " | ")
}

// A key set with keys of unsupported kinds keeps its supported keys (RFC
// 7517 section 5), and names the ones it left out.
func TestParseKeySet_SkipsUnsupportedKeys(t *testing.T) {
	ks, skipped, err := parseKeySet(rolloverJWKS(t))
	if err != nil {
		t.Fatalf("parseKeySet: %v", err)
	}
	if len(ks.Keys) != 1 || ks.Keys[0].KeyID != "test-kid" {
		t.Fatalf("keys = %+v, want the ES256 key only", ks.Keys)
	}
	want := "pq: unsupported key type | ed448: unsupported key type | bp: unsupported key type | unknown: unsupported key type"
	if got := skippedKinds(skipped); got != want {
		t.Errorf("skipped = %q, want %q", got, want)
	}
	if r := skippedReport(skipped); !strings.Contains(r, `kid="bp" kty="EC" crv="BP-384": unsupported key type`) {
		t.Errorf("report = %q", r)
	}

	// A set of supported keys only skips nothing.
	plain, err := json.Marshal(testKeySet(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, skipped, err := parseKeySet(plain); err != nil || len(skipped) != 0 {
		t.Errorf("plain set: skipped %v, err %v", skipped, err)
	}
}

// An entry that does not decode is left out like an unsupported one: it does
// not take the keys next to it down. It is told apart in the reason, also
// when it carries a second spelling of a member (go-jose matches member
// names exactly and refuses duplicates).
func TestParseKeySet_MalformedKeyIsSkipped(t *testing.T) {
	for name, tc := range map[string]struct{ entry, reason string }{
		"EC P-256 without coordinates":     {`{"kty":"EC","kid":"bad","crv":"P-256"}`, "malformed"},
		"EC P-256 with a short x":          {`{"kty":"EC","kid":"bad","crv":"P-256","x":"AAAA","y":"AAAA"}`, "malformed"},
		"Ed25519 with a short x":           {`{"kty":"OKP","kid":"bad","crv":"Ed25519","x":"AAAA"}`, "malformed"},
		"RSA without a modulus":            {`{"kty":"RSA","kid":"bad","e":"AQAB"}`, "malformed"},
		"EC without a curve":               {`{"kty":"EC","kid":"bad"}`, "malformed"},
		"OKP without a curve":              {`{"kty":"OKP","kid":"bad"}`, "malformed"},
		"no kty":                           {`{"kid":"bad"}`, "malformed"},
		"P-256 with a CRV of another case": {`{"kty":"EC","kid":"bad","crv":"P-256","CRV":"BP-384"}`, "malformed"},
		"a duplicate crv":                  {`{"kty":"EC","kid":"bad","crv":"P-256","crv":"BP-384"}`, "not a JWK"},
		"a curve that is not a string":     {`{"kty":"EC","kid":"bad","crv":7}`, "not a JWK"},
		"not an object":                    {`"nope"`, "not a JWK"},
		"two kids":                         {`{"kty":"EC","kid":"bad","kid":"worse","crv":7}`, "not a JWK"},
	} {
		ks, skipped, err := parseKeySet(rolloverJWKS(t, tc.entry))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(ks.Keys) != 1 || ks.Keys[0].KeyID != "test-kid" {
			t.Errorf("%s: keys = %+v, want the ES256 key only", name, ks.Keys)
		}
		last := skipped[len(skipped)-1]
		if len(skipped) != 5 || !strings.HasPrefix(last.reason, tc.reason) {
			t.Errorf("%s: skipped %q, want the last one %s", name, skippedKinds(skipped), tc.reason)
		}
		// The entry is named by its kid, unless it has none or states a
		// member twice (the decoder refuses such an entry as a whole).
		wantKid := "bad"
		if name == "not an object" || name == "two kids" || name == "a duplicate crv" {
			wantKid = ""
		}
		if last.kid != wantKid {
			t.Errorf("%s: kid = %q, want %q", name, last.kid, wantKid)
		}
		if len(last.reason) > len("malformed: ")+maxSkipReason {
			t.Errorf("%s: reason of %d bytes", name, len(last.reason))
		}
	}
}

// Only keys a signature can be verified with are kept: an encryption key, a
// key whose key_ops leaves out "verify", a private key and a symmetric key
// are left out, and never verify a token.
func TestParseKeySet_KeepsVerificationKeysOnly(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entry := func(k jose.JSONWebKey, extra string) string {
		t.Helper()
		b, err := json.Marshal(k)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(string(b), "}") + extra + "}"
	}
	pub := func(kid, use string) jose.JSONWebKey {
		return jose.JSONWebKey{Key: priv.Public(), KeyID: kid, Use: use}
	}
	body := rolloverJWKS(t,
		entry(pub("enc", "enc"), ""),
		entry(pub("ops-sign", ""), `,"key_ops":["sign"]`),
		entry(pub("ops-none", ""), `,"key_ops":[]`),
		entry(pub("ops-null", ""), `,"key_ops":null`),
		entry(pub("ops-string", ""), `,"key_ops":"verify"`),
		entry(jose.JSONWebKey{Key: priv.Public(), KeyID: "ecdh", Algorithm: "ECDH-ES"}, ""),
		entry(jose.JSONWebKey{Key: priv.Public(), KeyID: "p256-as-eddsa", Algorithm: "EdDSA"}, ""),
		entry(jose.JSONWebKey{Key: priv.Public(), KeyID: "p256-as-es384", Algorithm: "ES384"}, ""),
		entry(jose.JSONWebKey{Key: priv.Public(), KeyID: "p256-as-rs256", Algorithm: "RS256"}, ""),
		entry(jose.JSONWebKey{Key: priv.Public(), KeyID: "es256", Algorithm: "ES256"}, ""),
		entry(jose.JSONWebKey{Key: priv, KeyID: "private"}, ""),
		entry(jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "symmetric"}, ""),
		entry(pub("ops-verify", ""), `,"key_ops":["sign","verify"]`),
		entry(pub("no-use", ""), ""),
	)
	ks, skipped, err := parseKeySet(body)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, k := range ks.Keys {
		kept = append(kept, k.KeyID)
		if !k.IsPublic() {
			t.Errorf("kept %s, which is not a public key", k.KeyID)
		}
	}
	if got := strings.Join(kept, ","); got != "test-kid,es256,ops-verify,no-use" {
		t.Errorf("kept %s", got)
	}
	got := skippedKinds(skipped[4:])
	const ops = `key_ops is not a list that includes "verify"`
	want := `enc: use is "enc", not "sig" | ops-sign: ` + ops + ` | ops-none: ` + ops + ` | ops-null: ` + ops + ` | ops-string: ` + ops +
		` | ecdh: alg "ECDH-ES" is not a signature algorithm of this key` +
		` | p256-as-eddsa: alg "EdDSA" is not a signature algorithm of this key` +
		` | p256-as-es384: alg "ES384" is not a signature algorithm of this key` +
		` | p256-as-rs256: alg "RS256" is not a signature algorithm of this key | private: not a public key | symmetric: not a public key`
	if got != want {
		t.Errorf("skipped %q, want %q", got, want)
	}
	// Nothing of the private or symmetric key material is in the report.
	if r := skippedReport(skipped); strings.Contains(r, "0123456789abcdef") || strings.Contains(r, `"d"`) {
		t.Errorf("report carries key material: %s", r)
	}
}

// A response that is not a JWK Set, or has no usable key, is an error.
func TestParseKeySet_UnusableDocument(t *testing.T) {
	for name, body := range map[string]string{
		"no keys member":        `{}`,
		"an error document":     `{"error":"temporarily_unavailable"}`,
		"keys is null":          `{"keys":null}`,
		"keys is not an array":  `{"keys":"nope"}`,
		"KEYS in another case":  `{"KEYS":[` + string(mustJSON(t, testKeySet(t).Keys[0])) + `]}`,
		"keys twice":            `{"keys":[` + string(mustJSON(t, testKeySet(t).Keys[0])) + `],"keys":[]}`,
		"encryption alg only":   `{"keys":[` + strings.TrimSuffix(string(mustJSON(t, jose.JSONWebKey{Key: testKeySet(t).Keys[0].Key, KeyID: "e"})), "}") + `,"alg":"ECDH-ES"}]}`,
		"null key_ops only":     `{"keys":[` + strings.TrimSuffix(string(mustJSON(t, jose.JSONWebKey{Key: testKeySet(t).Keys[0].Key, KeyID: "n"})), "}") + `,"key_ops":null}]}`,
		"empty keys":            `{"keys":[]}`,
		"unsupported only":      `{"keys":[{"kty":"AKP","kid":"pq","alg":"ML-DSA-44","pub":"AAAA"}]}`,
		"malformed only":        `{"keys":[{"kty":"EC","kid":"bad","crv":"P-256"}]}`,
		"RSA zero modulus only": `{"keys":[{"kty":"RSA","kid":"bad","n":"AA","e":"AQAB","alg":"RS256"}]}`,
		"RSA 1024 bits only":    `{"keys":[` + string(mustJSON(t, jose.JSONWebKey{Key: smallRSAKey(t), KeyID: "small"})) + `]}`,
		"not JSON":              `<html>`,
		"an array":              `[]`,
	} {
		if ks, _, err := parseKeySet([]byte(body)); err == nil {
			t.Errorf("%s: accepted, with %d keys", name, len(ks.Keys))
		}
	}
	// The error names what was skipped.
	_, _, err := parseKeySet([]byte(`{"keys":[{"kty":"AKP","kid":"pq","alg":"ML-DSA-44","pub":"AAAA"}]}`))
	if err == nil || !strings.Contains(err.Error(), `kid="pq"`) {
		t.Errorf("err = %v", err)
	}
}

// A broken or empty response on refresh leaves the cached keys in place.
func TestFetcher_UnusableResponseKeepsTheCachedKeys(t *testing.T) {
	good, err := json.Marshal(testKeySet(t))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	body := good
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(ts.Close)

	f := NewFetcher(ts.URL, 0, nil, "")
	f.minFetchInterval = 0
	if err := f.fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	encOnly := strings.TrimSuffix(string(mustJSON(t, jose.JSONWebKey{Key: testKeySet(t).Keys[0].Key, KeyID: "e"})), "}") + `,"alg":"ECDH-ES"}`
	for _, bad := range []string{`{}`, `{"keys":[]}`, `{"error":"x"}`, `{"keys":[{"kty":"AKP","kid":"pq"}]}`,
		`{"keys":[{"kty":"RSA","kid":"bad","n":"AA","e":"AQAB","alg":"RS256"}]}`,
		`{"keys":[` + encOnly + `]}`, `{"keys":[` + strings.Replace(encOnly, "ECDH-ES", "EdDSA", 1) + `]}`, `{"KEYS":[` + string(good[len(`{"keys":[`):len(good)-2]) + `]}`} {
		mu.Lock()
		body = []byte(bad)
		mu.Unlock()
		if err := f.fetch(context.Background()); err == nil {
			t.Errorf("%s: the refresh succeeded", bad)
		}
		if keys, err := f.GetKey(context.Background(), "test-kid"); err != nil || len(keys) != 1 {
			t.Errorf("%s: the cached key is gone: %v", bad, err)
		}
	}
}

// Through the fetcher: tokens signed with the current key keep validating
// while the set also carries keys of a new algorithm.
func TestFetcher_GetKey_WithUnsupportedKeysInTheSet(t *testing.T) {
	// "test-kid" names the usable key and, as its successor of a new
	// algorithm would, a key that is left out.
	body := rolloverJWKS(t, `{"kty":"AKP","kid":"test-kid","alg":"ML-DSA-44","pub":"AAAA"}`, `{"kty":"EC","kid":"odd","crv":7}`)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(ts.Close)

	f := NewFetcher(ts.URL, 0, nil, "")
	f.minFetchInterval = 0
	// The first lookup, on a cold cache, already finds the usable key.
	key, err := f.GetKey(context.Background(), "test-kid")
	if err != nil || len(key) != 1 {
		t.Fatalf("GetKey(test-kid) on a cold cache = %v, %v", key, err)
	}
	// A skipped key is not returned, and the error says why.
	_, err = f.GetKey(context.Background(), "pq")
	if err == nil || !strings.Contains(err.Error(), "not usable: unsupported key type") {
		t.Errorf("GetKey(pq): %v", err)
	}
	// The same answer when the refresh is refused as too soon.
	f.minFetchInterval = time.Hour
	_, err = f.GetKey(context.Background(), "bp")
	if err == nil || !strings.Contains(err.Error(), "not usable: unsupported key type") {
		t.Errorf("GetKey(bp) while throttled: %v", err)
	}
	// An entry whose members do not decode is named by its kid too.
	_, err = f.GetKey(context.Background(), "odd")
	if err == nil || !strings.Contains(err.Error(), "not usable: not a JWK") {
		t.Errorf("GetKey(odd): %v", err)
	}
	// A kid the key set does not carry at all is still "not there".
	_, err = f.GetKey(context.Background(), "absent")
	if err == nil || strings.Contains(err.Error(), "not usable") {
		t.Errorf("GetKey(absent): %v", err)
	}
}

// Each tenant's skipped keys are logged when they change, not on every
// refresh, also when tenants with different key sets refresh in turn.
func TestFetcher_LogsSkippedKeysOncePerTenant(t *testing.T) {
	plain, err := json.Marshal(testKeySet(t))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	bodies := map[string][]byte{"a": rolloverJWKS(t), "b": plain}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		body := bodies[r.Header.Get("X-Tenant-ID")]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(ts.Close)

	var logged []string
	orig := logSkippedKeys
	logSkippedKeys = func(_, tenant, report string) { logged = append(logged, tenant+": "+report) }
	t.Cleanup(func() { logSkippedKeys = orig })

	f := NewFetcher(ts.URL, 0, nil, "")
	f.minFetchInterval = 0
	refresh := func(tenant string) {
		t.Helper()
		if err := f.fetch(ContextWithTenantID(context.Background(), tenant)); err != nil {
			t.Fatalf("fetch for %s: %v", tenant, err)
		}
	}
	for i := 0; i < 3; i++ {
		refresh("a")
		refresh("b")
	}
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "a: ") || !strings.Contains(logged[0], `kid="pq"`) {
		t.Fatalf("logged %q, want tenant a's keys once", logged)
	}
	// The set changes for a (the unsupported keys go away, then return):
	// the return is logged again.
	mu.Lock()
	bodies["a"] = plain
	mu.Unlock()
	refresh("a")
	mu.Lock()
	bodies["a"] = rolloverJWKS(t)
	mu.Unlock()
	refresh("a")
	refresh("a")
	if len(logged) != 2 {
		t.Errorf("logged %d times, want 2: %q", len(logged), logged)
	}
}

// Each signature algorithm fits the keys of its own type and curve only.
func TestAlgFitsKey(t *testing.T) {
	ec := func(c elliptic.Curve) any {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k.Public()
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]any{"P-256": ec(elliptic.P256()), "P-384": ec(elliptic.P384()), "P-521": ec(elliptic.P521()), "Ed25519": edPub, "RSA": rsaKey.Public()}
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		k, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		keys[p.String()] = k.PublicKey()
	}
	fits := map[string]string{
		"ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87", "ML-DSA": "",
		"ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "EdDSA": "Ed25519",
		"RS256": "RSA", "RS384": "RSA", "RS512": "RSA", "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
		"ECDH-ES": "", "HS256": "", "none": "",
	}
	for alg, want := range fits {
		for name, key := range keys {
			if got := algFitsKey(alg, key); got != (name == want) {
				t.Errorf("algFitsKey(%s, %s key) = %v", alg, name, got)
			}
		}
	}
}

// switchableJWKS serves whichever body is set, counts requests, and can be
// made to fail.
type switchableJWKS struct {
	mu       sync.Mutex
	body     []byte
	fail     bool
	requests int
}

func (s *switchableJWKS) set(body []byte, fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body, s.fail = body, fail
}

func (s *switchableJWKS) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

func (s *switchableJWKS) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	if s.fail {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(s.body)
}

// otherKeySet is a key set with one key under another kid.
func otherKeySet(t *testing.T) []byte {
	t.Helper()
	ks := testKeySet(t)
	ks.Keys[0].KeyID = "successor"
	return mustJSON(t, ks)
}

// A key withdrawn from the authorization server's key set stops verifying
// within one refresh interval, for a tenant taken from the request as for
// the configured one. The background refresh covers the configured tenant
// only; every other tenant's key set expires on use.
func TestFetcher_WithdrawnKeyExpiresForEveryTenant(t *testing.T) {
	const interval = 50 * time.Millisecond
	for name, tc := range map[string]struct {
		configured string
		ctx        context.Context
		start      bool
	}{
		"tenant from the request":               {"", ContextWithTenantID(context.Background(), "shard-7"), false},
		"tenant from the request, with Start":   {"", ContextWithTenantID(context.Background(), "shard-7"), true},
		"another tenant than the configured":    {"shard-1", ContextWithTenantID(context.Background(), "shard-7"), true},
		"no tenant, without background refresh": {"", context.Background(), false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &switchableJWKS{body: mustJSON(t, testKeySet(t))}
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)
			f := NewFetcher(ts.URL, interval, nil, tc.configured)
			f.minFetchInterval = 0
			if tc.start {
				f.Start(context.Background())
				t.Cleanup(f.Stop)
			}
			if _, err := f.GetKey(tc.ctx, "test-kid"); err != nil {
				t.Fatalf("the published key: %v", err)
			}
			// Within the interval the cached set answers without a request.
			before := srv.count()
			if _, err := f.GetKey(tc.ctx, "test-kid"); err != nil {
				t.Fatal(err)
			}
			if !tc.start && srv.count() != before {
				t.Errorf("a fresh key set was fetched again (%d requests, was %d)", srv.count(), before)
			}

			// The key is withdrawn. One interval later it no longer verifies.
			srv.set(otherKeySet(t), false)
			time.Sleep(interval + 20*time.Millisecond)
			if keys, err := f.GetKey(tc.ctx, "test-kid"); err == nil {
				t.Fatalf("a withdrawn key is still returned after the refresh interval: %d key(s)", len(keys))
			}
			if _, err := f.GetKey(tc.ctx, "successor"); err != nil {
				t.Errorf("the successor key: %v", err)
			}
		})
	}
}

// While the authorization server cannot be reached, a stale key set stays in
// use, as it does for the background refresh; it is replaced as soon as a
// refresh succeeds.
func TestFetcher_StaleKeySetServesWhileRefreshFails(t *testing.T) {
	const interval = 30 * time.Millisecond
	srv := &switchableJWKS{body: mustJSON(t, testKeySet(t))}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	f := NewFetcher(ts.URL, interval, nil, "")
	f.minFetchInterval = 0
	ctx := ContextWithTenantID(context.Background(), "shard-7")
	if _, err := f.GetKey(ctx, "test-kid"); err != nil {
		t.Fatal(err)
	}

	srv.set(nil, true)
	time.Sleep(interval + 20*time.Millisecond)
	before := srv.count()
	if _, err := f.GetKey(ctx, "test-kid"); err != nil {
		t.Errorf("the cached key while the server fails: %v", err)
	}
	if srv.count() == before {
		t.Error("a stale key set was used without trying to refresh it")
	}

	// Right after a failed refresh the stale set answers without another
	// try: the back-off that keeps a failing server from delaying lookups.
	before = srv.count()
	if _, err := f.GetKey(ctx, "test-kid"); err != nil || srv.count() != before {
		t.Errorf("within the retry interval: err %v, %d new request(s)", err, srv.count()-before)
	}

	// The server recovers; after the retry interval the set is refreshed.
	srv.set(otherKeySet(t), false)
	time.Sleep(interval + 20*time.Millisecond)
	if _, err := f.GetKey(ctx, "test-kid"); err == nil {
		t.Error("a withdrawn key is still returned after the server recovered")
	}
}

// A server that accepts the request and then stalls does not hold a lookup
// that has a cached key: the fetch is bounded, the lookup falls back to the
// cached set, and lookups arriving meanwhile are not held longer either.
func TestFetcher_StalledRefreshFallsBackToTheCachedKeys(t *testing.T) {
	const interval, fetchTimeout = 100 * time.Millisecond, 300 * time.Millisecond
	good := mustJSON(t, testKeySet(t))
	var stall atomic.Bool
	done := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stall.Load() {
			// Send the headers, then never the body.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			select {
			case <-done:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(good)
	}))
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(done) }) // runs before ts.Close

	f := NewFetcher(ts.URL, interval, nil, "") // nil: http.DefaultClient, which has no timeout
	f.minFetchInterval = 0
	f.fetchTimeout = fetchTimeout
	ctx := ContextWithTenantID(context.Background(), "shard-7") // no deadline
	if _, err := f.GetKey(ctx, "test-kid"); err != nil {
		t.Fatal(err)
	}

	stall.Store(true)
	time.Sleep(interval + 20*time.Millisecond)

	// Several lookups at once: one leads the refresh, the others wait for it.
	const lookups = 5
	errs := make(chan error, lookups)
	start := time.Now()
	for i := 0; i < lookups; i++ {
		go func() {
			_, err := f.GetKey(ctx, "test-kid")
			errs <- err
		}()
	}
	for i := 0; i < lookups; i++ {
		select {
		case err := <-errs:
			if err != nil {
				t.Errorf("lookup %d: %v", i, err)
			}
		case <-time.After(10 * fetchTimeout):
			t.Fatalf("lookup %d is still waiting after %v: the refresh is not bounded", i, time.Since(start))
		}
	}
	if took := time.Since(start); took < fetchTimeout/2 {
		t.Errorf("the lookups returned after %v: the stalled refresh was not attempted", took)
	}

	// The failed fetch took longer than the retry interval (the refresh
	// interval here is shorter than the fetch timeout). The back-off counts
	// from its end, so the next lookup answers from the cached set at once
	// and does not start another stalled fetch.
	start = time.Now()
	if _, err := f.GetKey(ctx, "test-kid"); err != nil {
		t.Errorf("the lookup right after the failed refresh: %v", err)
	}
	if took := time.Since(start); took > fetchTimeout/2 {
		t.Errorf("the lookup right after the failed refresh took %v: it started another fetch", took)
	}

	// A kid miss against the stalled server ends with an error, in time.
	missed := make(chan error, 1)
	go func() {
		_, err := f.GetKey(ContextWithTenantID(context.Background(), "shard-8"), "test-kid")
		missed <- err
	}()
	select {
	case err := <-missed:
		if err == nil {
			t.Error("a lookup with no cached key succeeded against a stalled server")
		}
	case <-time.After(10 * fetchTimeout):
		t.Fatal("a lookup with no cached key is still waiting: the fetch is not bounded")
	}
}

// While the refresh of a stale key set is in flight, a second lookup waits
// for it and does not use the stale set: a withdrawn key does not verify
// while its replacement is on the way.
func TestFetcher_LookupWaitsForAnInFlightRefreshOfAStaleSet(t *testing.T) {
	const interval = 30 * time.Millisecond
	good, replacement := mustJSON(t, testKeySet(t)), otherKeySet(t)
	var withdrawn atomic.Bool
	arrived, release := make(chan struct{}, 4), make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := good
		if withdrawn.Load() {
			body = replacement
			arrived <- struct{}{}
			<-release // hold the replacement response open
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(ts.Close)
	var once sync.Once
	releaseHeld := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseHeld) // runs before ts.Close

	f := NewFetcher(ts.URL, interval, nil, "")
	f.minFetchInterval = 0
	ctx := ContextWithTenantID(context.Background(), "shard-7")
	if _, err := f.GetKey(ctx, "test-kid"); err != nil {
		t.Fatal(err)
	}
	withdrawn.Store(true)
	time.Sleep(interval + 20*time.Millisecond)

	lookup := func() chan error {
		done := make(chan error, 1)
		go func() {
			_, err := f.GetKey(ctx, "test-kid")
			done <- err
		}()
		return done
	}
	first := lookup()
	select {
	case <-arrived:
	case <-time.After(2 * time.Second):
		t.Fatal("the refresh did not start")
	}
	// The refresh is in flight. A second lookup must not answer yet.
	second := lookup()
	select {
	case err := <-second:
		t.Fatalf("a lookup answered from the stale set during the refresh (err = %v)", err)
	case <-time.After(150 * time.Millisecond):
	}
	releaseHeld()
	for i, done := range []chan error{first, second} {
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("lookup %d returned the withdrawn key", i+1)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("lookup %d did not finish", i+1)
		}
	}
}

func smallRSAKey(t *testing.T) *rsa.PublicKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // a key the parser must refuse
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey
}

// An RSA key of 2048 bits is kept; shorter and degenerate ones are left out.
func TestParseKeySet_RSAModulus(t *testing.T) {
	full, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"keys":[` + string(mustJSON(t, jose.JSONWebKey{Key: &full.PublicKey, KeyID: "full", Algorithm: "RS256"})) + `,` +
		string(mustJSON(t, jose.JSONWebKey{Key: smallRSAKey(t), KeyID: "small"})) + `,` +
		`{"kty":"RSA","kid":"zero","n":"AA","e":"AQAB"}]}`
	ks, skipped, err := parseKeySet([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.Keys) != 1 || ks.Keys[0].KeyID != "full" {
		t.Errorf("kept %d keys", len(ks.Keys))
	}
	if got := skippedKinds(skipped); got != "small: RSA modulus shorter than 2048 bits | zero: RSA modulus shorter than 2048 bits" {
		t.Errorf("skipped %q", got)
	}
}

// A lookup whose caller goes away during the refresh does not start the
// tenant's retry back-off: the next lookup refreshes the stale set, and a
// withdrawn key is refused. The fetcher's own timeout does start it (see
// TestFetcher_StalledRefreshFallsBackToTheCachedKeys).
func TestFetcher_CancelledCallerDoesNotStartTheBackOff(t *testing.T) {
	const interval = 200 * time.Millisecond
	good, replacement := mustJSON(t, testKeySet(t)), otherKeySet(t)
	var withdrawn, slow atomic.Bool
	arrived := make(chan struct{}, 8)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := good
		if withdrawn.Load() {
			body = replacement
		}
		if slow.Load() {
			arrived <- struct{}{}
			<-r.Context().Done() // answer only after the caller has gone
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(ts.Close)

	f := NewFetcher(ts.URL, interval, nil, "")
	f.minFetchInterval = 0
	tenant := ContextWithTenantID(context.Background(), "shard-7")
	if _, err := f.GetKey(tenant, "test-kid"); err != nil {
		t.Fatal(err)
	}
	withdrawn.Store(true)
	slow.Store(true)
	time.Sleep(interval + 20*time.Millisecond)

	// Two abandoned lookups: one canceled, one past its own deadline.
	canceled, cancel := context.WithCancel(tenant)
	go func() {
		<-arrived
		cancel()
	}()
	_, _ = f.GetKey(canceled, "missing-kid")
	short, cancelShort := context.WithTimeout(tenant, 30*time.Millisecond)
	defer cancelShort()
	_, _ = f.GetKey(short, "missing-kid")

	// The endpoint answers again. The stale set is refreshed at once: the
	// abandoned lookups started no back-off.
	slow.Store(false)
	if keys, err := f.GetKey(tenant, "test-kid"); err == nil {
		t.Fatalf("a withdrawn key is returned after abandoned lookups: %d key(s)", len(keys))
	}
	if _, err := f.GetKey(tenant, "successor"); err != nil {
		t.Errorf("the successor key: %v", err)
	}
}

// RFC 9964 Appendix A.1: the key filter keeps the RFC's three AKP keys, and
// each verifies the RFC's own JWS. testdata/rfc9964_a1.json is those examples
// without their private keys.
func TestParseKeySet_RFC9964Examples(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9964_a1.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples []struct {
		JWK json.RawMessage `json:"jwk"`
		JWS string          `json:"jws"`
	}
	if err := json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	entries := make([]string, len(examples))
	for i, ex := range examples {
		entries[i] = string(ex.JWK)
	}
	ks, skipped, err := parseKeySet([]byte(`{"keys":[` + strings.Join(entries, ",") + `]}`))
	if err != nil || len(skipped) != 0 || len(ks.Keys) != 3 {
		t.Fatalf("kept %d keys, skipped %q, err %v", len(ks.Keys), skippedKinds(skipped), err)
	}
	algs := []jose.SignatureAlgorithm{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87}
	seen := map[string]bool{}
	for i, ex := range examples {
		key := ks.Keys[i]
		seen[key.Algorithm] = true
		pub, ok := key.Key.(*mldsa.PublicKey)
		if !ok || pub.Parameters().String() != key.Algorithm {
			t.Fatalf("%s: key is %T", key.Algorithm, key.Key)
		}
		sig, err := jose.ParseSignedCompact(ex.JWS, algs)
		if err != nil {
			t.Fatalf("%s: %v", key.Algorithm, err)
		}
		if _, err := sig.Verify(key.Key); err != nil {
			t.Errorf("%s: the RFC's JWS does not verify with the kept key: %v", key.Algorithm, err)
		}
		// Not with the key of another parameter set.
		if _, err := sig.Verify(ks.Keys[(i+1)%3].Key); err == nil {
			t.Errorf("%s: the RFC's JWS verified with the key of another parameter set", key.Algorithm)
		}
	}
	if len(seen) != 3 || !seen["ML-DSA-44"] || !seen["ML-DSA-65"] || !seen["ML-DSA-87"] {
		t.Errorf("examples cover %v", seen)
	}
}

// An AKP entry that is not a usable ML-DSA public key is left out, each for
// its own reason, next to one that is kept.
func TestParseKeySet_AKPKeys(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	good := string(mustJSON(t, jose.JSONWebKey{Key: priv.PublicKey(), KeyID: "good"}))
	private := string(mustJSON(t, jose.JSONWebKey{Key: priv, KeyID: "private"}))
	pub := strings.SplitN(strings.SplitN(good, `"pub":"`, 2)[1], `"`, 2)[0]
	body := `{"keys":[` + strings.Join([]string{
		good, private,
		`{"kty":"AKP","kid":"other-alg","alg":"SLH-DSA-SHA2-128s","pub":"AAAA"}`,
		`{"kty":"AKP","kid":"no-alg","pub":"` + pub + `"}`,
		`{"kty":"AKP","kid":"wrong-set","alg":"ML-DSA-44","pub":"` + pub + `"}`,
		`{"kty":"AKP","kid":"no-pub","alg":"ML-DSA-65"}`,
		`{"kty":"AKP","kid":"enc","alg":"ML-DSA-65","use":"enc","pub":"` + pub + `"}`,
	}, ",") + `]}`
	ks, skipped, err := parseKeySet([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.Keys) != 1 || ks.Keys[0].KeyID != "good" {
		t.Errorf("kept %d keys", len(ks.Keys))
	}
	reasons := map[string]string{}
	for _, s := range skipped {
		reasons[s.kid] = s.reason
	}
	for kid, want := range map[string]string{
		"private":   "not a public key",
		"other-alg": "unsupported key type",
		"no-alg":    "malformed",
		"wrong-set": "malformed",
		"no-pub":    "malformed",
		"enc":       `use is "enc"`,
	} {
		if !strings.HasPrefix(reasons[kid], want) {
			t.Errorf("%s: reason %q, want %q", kid, reasons[kid], want)
		}
	}
}
