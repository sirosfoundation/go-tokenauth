// Package jwks provides a JWKS fetcher with background refresh for validating
// AS-issued access tokens. It fetches the JSON Web Key Set from the AS's
// /.well-known/jwks.json endpoint and caches the keys.
package jwks

import (
	"container/list"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejson "github.com/go-jose/go-jose/v4/json"
)

// maxCachedTenants bounds the per-tenant key cache. The cache key comes
// from an unverified, attacker-influenced claim (see tenantForContext and
// issuerRequestTenantID in the validator package) — without a bound, an
// attacker sending many syntactically-valid-looking but distinct tenant
// values could grow the cache without limit (memory DoS). When the cache
// is at capacity, the least-recently-fetched tenant's entry is evicted to
// make room for a new one — except the operator-configured tenant (see
// protectedTenant), which is never evicted.
//
// maxCachedTenants alone does not bound the resulting *request*
// amplification: an attacker cycling through more than maxCachedTenants
// distinct tenants can still force one outbound JWKS fetch per distinct
// value, indefinitely, and repeatedly evict every non-protected entry.
// maxNewTenantFetchesPerWindow/newTenantFetchWindow (see touchTenantLocked)
// bound that separately, by rate-limiting fetches for tenants not already
// cached.
const maxCachedTenants = 256

// maxNewTenantFetchesPerWindow and newTenantFetchWindow bound how many
// previously-uncached tenants may trigger an outbound JWKS fetch within a
// given window (see touchTenantLocked). Already-cached tenants and the
// operator-configured tenant (see protectedTenant) are exempt and never
// count against this limit. This is the EFFECTIVE TOTAL across all
// admissionShardCount shards (see admissionShard) — NewFetcher divides it
// by admissionShardCount to get the per-shard limit, so the overall bound
// is unchanged from a single global counter, but a flood of claims hashing
// into one shard cannot exhaust the budget for claims hashing into
// another.
const (
	maxNewTenantFetchesPerWindow = 64
	newTenantFetchWindow         = time.Second
)

// admissionShardCount is the number of independent admission-rate-limiter
// shards (see admissionShard and admissionShardIndex). Sharding by tenant
// hash bounds the "blast radius" of a flood of distinct unverified tenant
// claims to roughly 1/admissionShardCount of the budget, rather than a
// single attacker being able to exhaust the entire new-tenant admission
// budget and starve legitimate, never-before-seen tenants that happen to
// hash elsewhere. It is a fixed, small constant specifically so this
// fairness improvement does not itself reintroduce unbounded (per-identity)
// state — the same bounded-memory principle behind maxCachedTenants.
const admissionShardCount = 32

// admissionShard is one independent new-tenant admission-rate-limiter
// bucket — see admissionShardCount.
type admissionShard struct {
	count   int
	resetAt time.Time
}

// admissionShardIndex deterministically maps tenant to one of
// f.admissionShards via FNV-1a. It doesn't need to be cryptographically
// strong — only to spread distinct tenant strings reasonably evenly
// across shards so one flood doesn't concentrate in a single bucket by
// construction. Uses len(f.admissionShards) rather than the
// admissionShardCount constant directly so tests can shrink the slice
// (e.g. to a single shard) for deterministic, global-style admission
// behavior when that's what a specific test is exercising.
func (f *Fetcher) admissionShardIndex(tenant string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(tenant)) // fnv's Write never returns an error
	return int(h.Sum32() % uint32(len(f.admissionShards)))
}

// defaultMinFetchInterval bounds how often a fetch may be re-attempted for
// the SAME tenant slot, independent of admission/eviction exemptions (see
// touchTenantLocked). touchTenantLocked only gates a tenant's first-ever (or
// evicted-and-returning) admission; it says nothing about how often a
// GetKey cache miss re-triggers a fetch for a tenant that's already
// admitted (cached, or the fallback/protected slot). The JWT's kid header
// is itself unverified and attacker-controlled, so an attacker who already
// has (or is exempt from) tenant admission can still send arbitrarily many
// distinct, nonexistent kid values to force a fresh outbound fetch on
// every single request. This cooldown bounds that independently of any
// exemption: no tenant slot, including the protected/fallback one, may be
// refetched more than once per defaultMinFetchInterval.
const defaultMinFetchInterval = time.Second

// defaultFetchTimeout bounds one fetch of a key set, from the request to the
// end of the body. The HTTP client may have no timeout of its own
// (http.DefaultClient has none), and a caller may bring no deadline; without
// a bound a stalled response would hold a lookup, and every lookup waiting
// for the same tenant's fetch, indefinitely.
const defaultFetchTimeout = 10 * time.Second

// maxStaleRetryInterval caps how long a stale key set is used before another
// refresh is tried after one that failed (see GetKey).
const maxStaleRetryInterval = 30 * time.Second

// Fetcher maintains cached copies of JWKS keys from a remote endpoint,
// partitioned per tenant.
//
// Fetcher instances are shared across concurrent callers (e.g. one Fetcher
// per Validator, serving every request that Validator handles). Nothing
// derived from a single caller's unverified claims may be stored as a
// scalar field on the struct itself, since that would leak between
// unrelated callers sharing the instance — see ContextWithTenantID, which
// is threaded through per call via context.Context instead. The key cache
// (keySets) is deliberately a map keyed by tenant rather than a single
// shared value: a cache hit for one tenant must never be served to a
// lookup for a different tenant, so every fetch and lookup resolves and
// uses the same effective tenant key (see tenantForContext) throughout.
// The untenanted case (no per-call tenant and no configuredTenantID) uses
// the empty string as its own, separate slot.
type Fetcher struct {
	url     string
	refresh time.Duration
	client  *http.Client
	mu      sync.RWMutex
	keySets map[string]*jose.JSONWebKeySet
	// inFlightFetches coalesces concurrent fetch calls for the SAME
	// tenant: only the first caller for a given tenant actually runs
	// admission/cooldown and the network round-trip; concurrent callers
	// for that tenant wait on its channel instead of independently
	// risking minFetchInterval throttling and returning a spurious error
	// for a request the in-flight fetch was about to satisfy anyway (see
	// fetch). Keyed and cleaned up per tenant, so its size is bounded by
	// however many distinct tenants have a fetch genuinely in flight at
	// once — inherently small and short-lived, not a new unbounded-growth
	// vector on top of the existing admission/cache bounds.
	inFlightFetches map[string]chan struct{}
	// lru and lruElems bound keySets to maxCachedTenants entries (see its
	// doc comment): lru's front is the most-recently-fetched tenant, back
	// is the least-recently-fetched and the next to be evicted.
	lru      *list.List
	lruElems map[string]*list.Element
	// cacheCapacity defaults to maxCachedTenants; only overridden by tests
	// to exercise eviction without a large number of fetches.
	cacheCapacity int
	// minFetchInterval defaults to defaultMinFetchInterval; only overridden
	// by tests to exercise throttling deterministically and quickly.
	minFetchInterval time.Duration
	// fetchTimeout bounds one fetch (see defaultFetchTimeout).
	fetchTimeout time.Duration
	lastFetch    time.Time
	cancel       context.CancelFunc

	// configuredTenantID is a static, operator-configured tenant identifier
	// supplied once at construction time (from validator.Config.TenantID).
	// Unlike a per-request tenant (see ContextWithTenantID), it is NOT
	// derived from any unverified JWT claim, never mutates after
	// construction, and so cannot leak between callers sharing this
	// Fetcher. It exists solely as the tenant fallback for
	// background-refresh fetches (Start's ticker), which run on the
	// context passed to Start and so never carry a per-call tenant of
	// their own; a real, per-call fetch always prefers ctx's tenant over
	// this value. It also identifies the one tenant slot that is exempt
	// from LRU eviction and new-tenant rate limiting — see
	// protectedTenant.
	configuredTenantID string

	// admissionShards implement the new-tenant fetch rate limiter described
	// at maxNewTenantFetchesPerWindow, sharded by tenant hash (see
	// admissionShardIndex) rather than a single shared counter: an
	// attacker flooding with many distinct unverified tenant claims
	// consumes budget only in the shard(s) their claims hash into, so a
	// legitimate new tenant hashing into a different shard is unaffected
	// — bounding the "blast radius" of one flood to roughly
	// 1/admissionShardCount of the tenant space instead of the whole
	// budget. admissionLimit is the PER-SHARD limit (so the effective
	// total capacity across all shards is admissionLimit *
	// admissionShardCount); admissionLimit/admissionWindow default to
	// maxNewTenantFetchesPerWindow/newTenantFetchWindow, divided
	// appropriately in NewFetcher; only overridden by tests for
	// determinism. All shards are read and written only from
	// touchTenantLocked, under f.mu (write lock) — folded into the same
	// critical section as eviction/creation so that "is this tenant
	// currently cached" and "admit/evict/create" happen atomically with
	// respect to each other (an earlier, two-step version of this check
	// read the cache under a separate, released lock, letting a
	// concurrent eviction slip a re-admission through without charging
	// the budget).
	// admissionShards defaults to admissionShardCount entries; only
	// overridden by tests (e.g. shrunk to a single shard) to get
	// deterministic, global-style admission behavior when that's what a
	// specific test is exercising rather than the sharded fairness
	// property itself.
	admissionShards []admissionShard
	admissionLimit  int
	admissionWindow time.Duration

	// nextGeneration is a Fetcher-wide, monotonically increasing counter.
	// Each admitted fetch attempt (see touchTenantLocked) gets the next
	// value, unique across this Fetcher's entire lifetime — including
	// across a tenant's eviction and later re-admission. A per-slot
	// counter that reset to 1 on every re-admission could coincide with a
	// still-in-flight, pre-eviction fetch's generation, letting
	// commitFetchResultLocked mistake a stale response for current.
	nextGeneration uint64
}

type tenantIDContextKey struct{}

// ContextWithTenantID attaches a tenant ID to ctx for issuer-bound requests.
func ContextWithTenantID(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, tenantIDContextKey{}, tenantID)
}

type internalRefreshContextKey struct{}

// internalRefreshContext marks ctx as Start's own internal background
// refresh — never set by, or reachable from, any external request. "ctx
// carries no explicit tenant claim" is true both for a genuine internal
// refresh AND for an ordinary per-call request whose token simply has no
// tenant/tenant_id claim (or an invalidated one); those are NOT the same
// trust level, so tenantForContext checks for this marker explicitly
// rather than treating "no claim" alone as license to use
// configuredTenantID. Only Start applies this marker (see its use there).
func internalRefreshContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, internalRefreshContextKey{}, true)
}

// NewFetcher creates a JWKS fetcher for the given URL.
// If refreshInterval is 0, defaults to 5 minutes.
// If client is nil, http.DefaultClient is used.
// configuredTenantID, if non-empty, is a static, operator-configured tenant
// identifier used as the X-Tenant-ID header for background-refresh fetches,
// which have no per-call tenant of their own. Per-call fetches driven by a
// real request (see ContextWithTenantID) always take precedence over it.
func NewFetcher(url string, refreshInterval time.Duration, client *http.Client, configuredTenantID string) *Fetcher {
	if refreshInterval == 0 {
		refreshInterval = 5 * time.Minute
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &Fetcher{
		url:                url,
		refresh:            refreshInterval,
		client:             client,
		keySets:            make(map[string]*jose.JSONWebKeySet),
		inFlightFetches:    make(map[string]chan struct{}),
		lru:                list.New(),
		lruElems:           make(map[string]*list.Element),
		cacheCapacity:      maxCachedTenants,
		minFetchInterval:   defaultMinFetchInterval,
		fetchTimeout:       defaultFetchTimeout,
		configuredTenantID: configuredTenantID,
		admissionShards:    make([]admissionShard, admissionShardCount),
		// Per-shard limit: dividing the effective total
		// (maxNewTenantFetchesPerWindow) across admissionShardCount shards
		// keeps the overall bound the same as a single global counter
		// while adding fairness — see admissionShard's doc comment. At
		// least 1 per shard even if the division would round down to 0.
		admissionLimit:  max(1, maxNewTenantFetchesPerWindow/admissionShardCount),
		admissionWindow: newTenantFetchWindow,
	}
}

// tenantLRUEntry is the value stored in each Fetcher.lru node.
//
// protected starts false unless the entry is FIRST created by a fetch
// whose tenant came from the static fallback path (viaFallback — see
// tenantForContext), never by an explicit per-call claim, so an attacker
// sending an explicit claim that happens to equal the configured tenant's
// string cannot manufacture eviction-protected status merely by creating
// the slot first. A later touchTenantLocked call for the SAME tenant
// string does upgrade protected to true if THAT call is itself
// viaFallback — so a slot an attacker's spoofed claim created first still
// ends up correctly protected once a genuine fallback fetch subsequently
// claims the same tenant string. protected is never downgraded once set.
//
// lastAttempt records when a fetch was last attempted for this tenant
// (successful or not), enforcing minFetchInterval between attempts
// regardless of protected/admission status — see defaultMinFetchInterval.
//
// incarnation identifies THIS creation of the slot: it's assigned once,
// when the slot is created (whether that's truly the first time, or a
// fresh re-admission after eviction), and never changes for as long as
// this incarnation of the slot exists. Eviction followed by re-admission
// always produces a brand-new incarnation (drawn from the Fetcher-wide
// nextGeneration counter, which never resets), so a response captured
// under a previous incarnation can never be mistaken for current — see
// commitFetchResultLocked.
//
// committed is the seq (see fetchAttempt) of the most recently
// SUCCESSFULLY COMMITTED response for this incarnation, not merely the
// most recently ATTEMPTED one — 0 means nothing has committed yet. This
// distinction matters: fetch's HTTP round-trip runs without holding f.mu,
// so a slower attempt can still be in flight when a later attempt for the
// same tenant is admitted. If the later attempt then fails (network
// error, non-200, etc.), it never calls commitFetchResultLocked at all,
// so it must not be able to block the earlier, slower attempt's
// eventual success from committing — only an attempt whose response has
// actually landed should be able to supersede an older one.
type tenantLRUEntry struct {
	tenant      string
	protected   bool
	lastAttempt time.Time
	incarnation uint64
	committed   uint64
	// committedAt is when this tenant's key set was last fetched. A key set
	// older than the refresh interval is refreshed before it is used (see
	// GetKey): the background refresh covers the configured tenant only.
	committedAt time.Time
	// failedAt is when a fetch for this tenant last ended in failure. A
	// stale set is not refreshed again until the retry interval has passed
	// since then (see refreshDueLocked).
	failedAt time.Time
	// skipped describes the keys the last committed fetch for this tenant
	// left out (see parseKeySet), so that an unchanged set is logged once.
	// It lives and is evicted with the tenant's cache slot.
	skipped string
	// skippedKids gives, for each left-out key that has a kid, why it was
	// left out: a lookup of that kid says so instead of "not found".
	skippedKids map[string]string
}

// fetchAttempt identifies one admitted fetch attempt for commitFetchResultLocked.
type fetchAttempt struct {
	incarnation uint64
	seq         uint64
}

// touchTenantLocked records an attempt to fetch tenant right now,
// combining LRU/eviction bookkeeping with new-tenant admission control in
// one critical section. An earlier, two-step version of this check read
// "is this tenant cached" via a separate, released lock before this
// function ran; a concurrent eviction could slip in between the two
// steps, letting a re-admission through without ever charging the
// admission budget. Folding both decisions into this single call under
// f.mu (write lock) closes that gap: "is this tenant currently cached",
// "does it need to consume the new-tenant admission budget", and
// "evict/create its slot" are now all decided atomically.
//
// For an existing entry: enforces minFetchInterval since that tenant's
// last attempt (returning allowed=false, without updating anything, if
// attempted too soon) and upgrades protected to true if this attempt is
// viaFallback. For a brand-new (or evicted-and-returning) tenant: the
// fallback/protected tenant (viaFallback) is always admitted; any other
// new tenant is subject to admissionLimit/admissionWindow, so an attacker
// cycling through many distinct unverified tenant claims cannot generate
// unbounded outbound requests or repeatedly evict legitimate entries by
// forcing constant churn. An admitted new tenant's slot is created
// (lastAttempt = now, protected = viaFallback), evicting the
// least-recently-attempted non-protected entry first if the cache is
// already at cacheCapacity — or, if every existing entry is protected and
// so nothing is evictable, rejecting this admission outright (rolling
// back the admission-budget charge above, if any) rather than letting the
// cache silently grow past cacheCapacity.
//
// Caller must hold f.mu (write lock). allowed reports whether the attempt
// may proceed to the network — fetch must not do so if it's false.
// attempt must be passed back to commitFetchResultLocked unchanged.
func (f *Fetcher) touchTenantLocked(tenant string, viaFallback bool) (allowed bool, attempt fetchAttempt) {
	now := time.Now()

	if el, ok := f.lruElems[tenant]; ok {
		entry, _ := el.Value.(tenantLRUEntry) // always this type: only touchTenantLocked pushes onto lru
		// Apply the protected upgrade unconditionally, even if this
		// attempt turns out to be throttled below: a genuine fallback
		// call must still be able to mark an existing (e.g.
		// spoofed-claim-created) slot as protected without needing to
		// reach the network. Deferring this past the throttle check would
		// let a slot the fallback path hasn't yet had an UNTHROTTLED
		// chance to touch remain evictable indefinitely under sustained
		// churn.
		if viaFallback {
			entry.protected = true
		}
		throttled := now.Sub(entry.lastAttempt) < f.minFetchInterval
		if !throttled {
			f.nextGeneration++
			entry.lastAttempt = now
		}
		el.Value = entry
		if throttled {
			return false, fetchAttempt{}
		}
		f.lru.MoveToFront(el)
		return true, fetchAttempt{incarnation: entry.incarnation, seq: f.nextGeneration}
	}

	// Not currently cached: a genuinely new (or evicted-and-returning)
	// tenant admission. viaFallback (never a string match — see
	// tenantForContext) is what exempts a call from the limiter, so an
	// attacker cannot bypass it merely by guessing or copying the
	// configured tenant's value.
	chargedAdmission := false
	var shard *admissionShard
	if !viaFallback {
		shard = &f.admissionShards[f.admissionShardIndex(tenant)]
		if now.After(shard.resetAt) {
			shard.count = 0
			shard.resetAt = now.Add(f.admissionWindow)
		}
		if shard.count >= f.admissionLimit {
			return false, fetchAttempt{}
		}
		shard.count++
		chargedAdmission = true
	}

	if f.lru.Len() >= f.cacheCapacity {
		evicted := false
		for oldest := f.lru.Back(); oldest != nil; oldest = oldest.Prev() {
			entry, _ := oldest.Value.(tenantLRUEntry)
			if entry.protected {
				continue // never evict a slot protected by a genuine fallback fetch
			}
			f.lru.Remove(oldest)
			delete(f.lruElems, entry.tenant)
			delete(f.keySets, entry.tenant)
			evicted = true
			break
		}
		if !evicted {
			// Every existing entry is protected (only possible with
			// cacheCapacity == 1 and a configured tenant): there is
			// nothing to evict, so reject this admission rather than
			// grow the cache past cacheCapacity.
			if chargedAdmission {
				shard.count--
			}
			return false, fetchAttempt{}
		}
	}
	f.nextGeneration++
	incarnation := f.nextGeneration
	f.nextGeneration++
	seq := f.nextGeneration
	entry := tenantLRUEntry{tenant: tenant, protected: viaFallback, lastAttempt: now, incarnation: incarnation}
	f.lruElems[tenant] = f.lru.PushFront(entry)
	return true, fetchAttempt{incarnation: incarnation, seq: seq}
}

// commitResult reports what commitFetchResultLocked did with a fetch
// response.
type commitResult int

const (
	// commitOK: the response was stored — this attempt is now the most
	// recently committed one for its incarnation.
	commitOK commitResult = iota
	// commitDiscardedEvicted: the tenant's slot no longer exists, or now
	// belongs to a different incarnation (evicted and re-created since
	// this attempt was admitted). The response is genuinely lost — fetch
	// retries once for this reason (see fetch's retry loop) since the
	// fetch itself succeeded and a fresh admission is likely to succeed
	// too.
	commitDiscardedEvicted
	// commitDiscardedSuperseded: a newer attempt for the SAME incarnation
	// already committed fresher keys. No retry is needed: the cache
	// already holds current data for this tenant.
	commitDiscardedSuperseded
)

// commitFetchResultLocked stores ks for tenant only if attempt.incarnation
// still matches the tenant's current slot (i.e. it hasn't been evicted and
// re-created since this attempt was admitted — see tenantLRUEntry) AND no
// attempt with a higher seq has already committed for this same
// incarnation. A stale response (slot gone, different incarnation, or
// superseded by an already-committed newer attempt) is silently discarded
// rather than resurrecting an evicted entry, crossing into a different
// incarnation of the same tenant string, or overwriting fresher committed
// keys with older ones. Crucially, this compares against the last
// COMMITTED seq, not the last ATTEMPTED one: an attempt that was admitted
// but never successfully committed (e.g. its HTTP request failed) must
// not be able to block an older, slower attempt's eventual success.
// Caller must hold f.mu (write lock).
func (f *Fetcher) commitFetchResultLocked(tenant string, attempt fetchAttempt, ks *jose.JSONWebKeySet) commitResult {
	el, ok := f.lruElems[tenant]
	if !ok {
		return commitDiscardedEvicted // slot was evicted before this response arrived
	}
	entry, _ := el.Value.(tenantLRUEntry)
	if entry.incarnation != attempt.incarnation {
		return commitDiscardedEvicted // this tenant slot has since been evicted and re-created
	}
	if entry.committed >= attempt.seq {
		return commitDiscardedSuperseded // a newer attempt already committed for this incarnation
	}
	entry.committed = attempt.seq
	entry.committedAt = time.Now()
	el.Value = entry
	f.keySets[tenant] = ks
	f.lastFetch = time.Now()
	return commitOK
}

// tenantForContext resolves the effective tenant key to use for both the
// outbound X-Tenant-ID header and the per-tenant cache slot: a per-call
// tenant from ctx if present; otherwise the static, operator-configured
// fallback IF ctx is a genuine internal-refresh call (see
// internalRefreshContext); otherwise "" (the untenanted default slot,
// used by ordinary per-call requests whose token carries no tenant claim
// at all). fetch and GetKey both call this so they always agree on which
// tenant a given call is for.
//
// An ordinary request with no tenant claim resolving to configuredTenantID
// would be wrong: Config.TenantID exists solely to keep Start's background
// refresh warm for one known, operator-chosen tenant, not to silently
// reroute real, tenantless request-driven lookups to it — that could
// select the wrong tenant's keys for validation. Distinguishing "no claim"
// from "genuine internal refresh" is exactly what prevents that: only
// Start's own calls carry the internalRefreshContext marker.
//
// viaFallback reports whether tenant came from that static, internal-only
// fallback — never because an explicit per-call claim happened to equal
// that same string, and never merely because a request lacked a tenant
// claim. This distinction matters: only the fallback path is trusted,
// operator-configured provenance (see touchTenantLocked and
// touchTenantLocked's protected flag); an attacker's own claim (or an
// ordinary request's absent claim) must never be able to buy the same
// trust.
func (f *Fetcher) tenantForContext(ctx context.Context) (tenant string, viaFallback bool) {
	if tenantID, ok := ctx.Value(tenantIDContextKey{}).(string); ok && tenantID != "" {
		return tenantID, false
	}
	if isInternalRefresh, _ := ctx.Value(internalRefreshContextKey{}).(bool); isInternalRefresh {
		return f.configuredTenantID, true
	}
	return "", false
}

// Start begins background key refresh. Call Stop() to clean up.
func (f *Fetcher) Start(ctx context.Context) {
	ctx, f.cancel = context.WithCancel(ctx)
	refreshCtx := internalRefreshContext(ctx)

	// Initial fetch (best-effort).
	_ = f.fetch(refreshCtx)

	go func() {
		ticker := time.NewTicker(f.refresh)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_ = f.fetch(refreshCtx)
			case <-ctx.Done():
				return
			}
		}
	}()
}

// Stop cancels background refresh.
func (f *Fetcher) Stop() {
	if f.cancel != nil {
		f.cancel()
	}
}

// KeySet returns the cached JWKS for the given tenant ("" for the
// untenanted/default slot — see tenantForContext). May be nil if no fetch
// has succeeded for that tenant yet.
func (f *Fetcher) KeySet(tenant string) *jose.JSONWebKeySet {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.keySets[tenant]
}

// GetKey looks up a key by kid, scoped to ctx's effective tenant (see
// tenantForContext). If the kid is not found in that tenant's cache,
// triggers an on-demand refresh for that same tenant and retries once
// (handles key rotation race). A cache hit for one tenant is never
// returned for a lookup resolving to a different tenant.
func (f *Fetcher) GetKey(ctx context.Context, kid string) ([]jose.JSONWebKey, error) {
	tenant, _ := f.tenantForContext(ctx)

	f.mu.RLock()
	ks := f.keySets[tenant]
	stale := f.refreshDueLocked(tenant)
	f.mu.RUnlock()

	// A key set no older than the refresh interval is used as it is. An
	// older one is refreshed first, so that a key the authorization server
	// has withdrawn stops verifying within one interval for every tenant,
	// not only for the configured tenant the background refresh covers.
	if ks != nil && !stale {
		keys := ks.Key(kid)
		if len(keys) > 0 {
			return keys, nil
		}
	}

	// The key set is stale, or the kid is not in it (a key rotation, say):
	// refresh. fetch resolves the same tenant from ctx, so this refreshes
	// (and re-checks) the same cache slot, never a different tenant's. When
	// the refresh fails the cached set stays in use, as it does for the
	// background refresh: an unreachable authorization server does not
	// take its relying parties down. The fetch is bounded (fetchTimeout),
	// and after a failed one the stale set is used without another try for
	// a while (see refreshDueLocked), so a stalled server delays a lookup
	// that has a cached key at most once per retry interval.
	fetchErr := f.fetch(ctx)

	f.mu.RLock()
	defer f.mu.RUnlock()
	ks = f.keySets[tenant]
	if ks != nil {
		// A usable key comes first: a kid may name both a usable key and
		// one that was left out.
		if keys := ks.Key(kid); len(keys) > 0 {
			return keys, nil
		}
	}
	// A key the tenant's key set carries but this library cannot use is
	// reported as such, also when the refresh was refused as too soon: the
	// key set is known, and the reason is what an operator needs.
	if reason := f.skippedReasonLocked(tenant, kid); reason != "" {
		return nil, fmt.Errorf("jwks: key %q is in the key set but not usable: %s", kid, reason)
	}
	if fetchErr != nil {
		return nil, fmt.Errorf("jwks: failed to refresh keys: %w", fetchErr)
	}
	if ks == nil {
		return nil, fmt.Errorf("jwks: no keys available")
	}
	return nil, fmt.Errorf("jwks: key %q not found", kid)
}

// fetch retrieves the JWKS from the remote endpoint for ctx's effective
// tenant (see tenantForContext) and stores it in that tenant's cache
// slot — never in a single shared slot that a different tenant's lookup
// could also read.
//
// Concurrent calls for the SAME tenant are coalesced: only the first
// caller for a given tenant actually runs admission/cooldown and the
// network round-trip; any other caller for that same tenant that arrives
// while one is already in flight simply waits for it to finish and
// returns nil, leaving GetKey's own post-fetch cache check to determine
// the outcome. Without this, a burst of concurrent cache-miss lookups for
// the same tenant (e.g. right after a cold start or a key rotation) would
// have every caller but the first independently hit minFetchInterval's
// cooldown and fail outright, even though the first caller's in-flight
// fetch was about to satisfy all of them.
func (f *Fetcher) fetch(ctx context.Context) error {
	tenant, viaFallback := f.tenantForContext(ctx)

	f.mu.Lock()
	if ch, inFlight := f.inFlightFetches[tenant]; inFlight {
		// Preserve fallback provenance even when joining a fetch that a
		// non-fallback caller already started: a genuine fallback call
		// (e.g. Start's ticker) must still be able to mark this slot
		// protected, even though it isn't the one doing admission or the
		// network round-trip this time. The leader's own call to
		// touchTenantLocked (which created this entry, if it exists at
		// all) has already returned by the time any follower can observe
		// inFlight == true — both happen under this same lock — so it's
		// safe to look the entry up here directly.
		if viaFallback {
			if el, ok := f.lruElems[tenant]; ok {
				entry, _ := el.Value.(tenantLRUEntry)
				entry.protected = true
				el.Value = entry
			}
		}
		f.mu.Unlock()
		select {
		case <-ch:
			return nil // the in-flight fetch has completed; caller re-checks the cache itself
		case <-ctx.Done():
			// Honor the follower's own context: without this, a canceled
			// request handler would block until an unrelated, possibly
			// slow or stalled leader fetch finishes, letting goroutines
			// accumulate and defeating request deadlines.
			return ctx.Err()
		}
	}
	ch := make(chan struct{})
	f.inFlightFetches[tenant] = ch
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		delete(f.inFlightFetches, tenant)
		f.mu.Unlock()
		close(ch)
	}()

	// maxFetchAttempts bounds a narrow retry: if this tenant's slot is
	// evicted by unrelated churn (from OTHER tenants' admissions) while
	// THIS fetch's HTTP round-trip is in flight — which runs without
	// holding f.mu — the response is correctly discarded as stale rather
	// than resurrecting the evicted slot (see commitFetchResultLocked),
	// but without a retry the caller would see a spurious "no keys
	// available" failure despite the fetch having actually succeeded.
	// Retrying re-admits the tenant fresh (its slot no longer exists, so
	// this is an ordinary new admission, not throttled by
	// minFetchInterval) and is enough to recover from an isolated
	// eviction race without risking unbounded work under sustained,
	// adversarial churn. This loop still holds the SAME in-flight
	// registration across any retry, so concurrent followers wait for the
	// final outcome rather than each independently retrying too.
	const maxFetchAttempts = 2
	var lastErr error
	for i := 0; i < maxFetchAttempts; i++ {
		committed, err := f.doFetchAttempt(ctx, tenant, viaFallback)
		if err != nil {
			return err
		}
		if committed {
			return nil
		}
		lastErr = fmt.Errorf("jwks: fetch for tenant %q succeeded but its cache slot was evicted before the response could be committed", tenant)
	}
	return lastErr
}

// doFetchAttempt performs one admission/cooldown-checked fetch attempt for
// tenant and reports whether its response was actually committed to the
// cache (see commitFetchResultLocked). committed is false with a nil error
// when the response was discarded because the tenant's slot was evicted
// while the request was in flight — not because it was superseded by a
// newer, already-committed attempt, which needs no retry since fresher
// keys are already in place either way.
func (f *Fetcher) doFetchAttempt(ctx context.Context, tenant string, viaFallback bool) (committed bool, err error) {
	// touchTenantLocked decides both new-tenant admission and the
	// minFetchInterval refetch cooldown in one atomic step (see its doc
	// comment for why that matters) — bounding both tenant cardinality
	// and, independently, how often any single tenant slot may be
	// refetched at all.
	f.mu.Lock()
	allowed, attempt := f.touchTenantLocked(tenant, viaFallback)
	f.mu.Unlock()
	if !allowed {
		return false, fmt.Errorf("jwks: refusing to fetch for tenant %q (rate-limited or attempted too soon)", tenant)
	}

	callerCtx := ctx
	ctx, cancel := context.WithTimeout(ctx, f.fetchTimeout)
	defer cancel()
	// A fetch that was admitted and then failed is noted when it ends,
	// however long it took: the back-off counts from here. A fetch that
	// ended because its caller went away (canceled, or past the caller's
	// own deadline) says nothing about the endpoint and is not noted:
	// otherwise callers could keep a tenant's stale set in use by
	// abandoning requests. The fetcher's own timeout does count.
	defer func() {
		if err != nil && callerCtx.Err() == nil {
			f.mu.Lock()
			if el, ok := f.lruElems[tenant]; ok {
				entry, _ := el.Value.(tenantLRUEntry)
				if entry.incarnation == attempt.incarnation {
					entry.failedAt = time.Now()
					el.Value = entry
				}
			}
			f.mu.Unlock()
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return false, fmt.Errorf("jwks: failed to create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	// tenant is "" for the untenanted case (no per-call tenant and no
	// configuredTenantID) — send no header then, exactly as before.
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("jwks: fetch failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("jwks: endpoint returned %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB limit
	if err != nil {
		return false, fmt.Errorf("jwks: failed to read response: %w", err)
	}

	ks, skipped, err := parseKeySet(body)
	if err != nil {
		return false, fmt.Errorf("jwks: failed to parse JWKS: %w", err)
	}

	f.mu.Lock()
	result := f.commitFetchResultLocked(tenant, attempt, ks)
	// Log a tenant's set of skipped keys when it changes, not on every
	// refresh: each tenant may be served another key set.
	report := skippedReport(skipped)
	changed := result == commitOK && f.noteSkippedLocked(tenant, report, skipped)
	f.mu.Unlock()
	if changed && report != "" {
		logSkippedKeys(f.url, tenant, report)
	}

	return result != commitDiscardedEvicted, nil
}

// logSkippedKeys reports the keys a fetch left out. A variable so that tests
// can observe it.
var logSkippedKeys = func(url, tenant, report string) {
	slog.Warn("jwks: skipped keys of an unsupported type", "url", url, "tenant", tenant, "keys", report)
}

// noteSkippedLocked records the tenant's current set of skipped keys and
// reports whether it differs from the previous one. Caller must hold f.mu
// (write lock), and the tenant's slot must exist.
func (f *Fetcher) noteSkippedLocked(tenant, report string, skipped []skippedKey) bool {
	el, ok := f.lruElems[tenant]
	if !ok {
		return false
	}
	entry, _ := el.Value.(tenantLRUEntry)
	changed := entry.skipped != report
	entry.skipped = report
	entry.skippedKids = nil
	for _, s := range skipped {
		if s.kid == "" {
			continue
		}
		if entry.skippedKids == nil {
			entry.skippedKids = make(map[string]string)
		}
		if _, dup := entry.skippedKids[s.kid]; !dup {
			entry.skippedKids[s.kid] = s.reason
		}
	}
	el.Value = entry
	return changed
}

// refreshDueLocked reports whether the tenant's cached key set must be
// refreshed before it is used: it is older than the refresh interval, and
// no fetch for it has failed too recently. The second condition is a
// back-off: after a failed fetch the stale set is used until the retry
// interval (the refresh interval, at most maxStaleRetryInterval) has passed
// since the failure, counted from when the fetch ended. A fetch in flight is
// not a failed one. Caller must hold f.mu.
func (f *Fetcher) refreshDueLocked(tenant string) bool {
	el, ok := f.lruElems[tenant]
	if !ok {
		return false
	}
	entry, _ := el.Value.(tenantLRUEntry)
	if entry.committedAt.IsZero() || time.Since(entry.committedAt) <= f.refresh {
		return false
	}
	// While a fetch for this tenant is in flight the outcome is not known
	// yet: the lookup waits for it (fetch joins it) and does not use the
	// stale set. The back-off below is for after a fetch has failed.
	if _, inFlight := f.inFlightFetches[tenant]; inFlight {
		return true
	}
	retry := f.refresh
	if retry > maxStaleRetryInterval {
		retry = maxStaleRetryInterval
	}
	failedSinceCommit := entry.failedAt.After(entry.committedAt)
	return !failedSinceCommit || time.Since(entry.failedAt) > retry
}

// skippedReasonLocked returns why the tenant's latest key set left out the
// key with this kid, or "". Caller must hold f.mu.
func (f *Fetcher) skippedReasonLocked(tenant, kid string) string {
	el, ok := f.lruElems[tenant]
	if !ok {
		return ""
	}
	entry, _ := el.Value.(tenantLRUEntry)
	return entry.skippedKids[kid]
}

// skippedKey is a JWK Set entry that parseKeySet left out.
type skippedKey struct {
	kid    string
	kty    string
	crv    string
	reason string
}

// skippedReport is the log form of a list of skipped keys.
func skippedReport(skipped []skippedKey) string {
	parts := make([]string, len(skipped))
	for i, s := range skipped {
		parts[i] = fmt.Sprintf("kid=%q kty=%q crv=%q: %s", s.kid, s.kty, s.crv, s.reason)
	}
	return strings.Join(parts, "; ")
}

// maxSkipReason bounds the text kept from a decoding error.
const maxSkipReason = 120

// parseKeySet decodes a JWK Set entry by entry and keeps the keys a token
// signature can be verified with. Every other entry is left out and
// described in skipped, and does not affect the keys next to it (RFC 7517
// section 5):
//
//   - a key of a type or curve this library does not support (kty AKP, OKP
//     with crv Ed448, EC on a Brainpool curve, an unknown kty), which lets an
//     authorization server publish a key of a new algorithm next to its
//     current ones;
//   - a key that does not decode, or an entry that is not a key;
//   - a key that is not for verifying signatures: "use" other than "sig",
//     "key_ops" without "verify", a private key, a symmetric key.
//
// Leaving a key out never lets a token verify that otherwise would not; a
// token signed with that key is refused.
//
// The document itself must be a JWK Set with at least one usable key. One
// that is not ("keys" missing or not an array, or no usable key in it) is an
// error, so that a broken or empty response does not replace a cached set.
func parseKeySet(body []byte) (ks *jose.JSONWebKeySet, skipped []skippedKey, err error) {
	// go-jose's decoder throughout: it matches member names exactly and
	// refuses duplicates, so "keys" is the member of that name and no other.
	var raw struct {
		Keys *[]josejson.RawMessage `json:"keys"`
	}
	if err := josejson.Unmarshal(body, &raw); err != nil {
		return nil, nil, err
	}
	if raw.Keys == nil {
		return nil, nil, errors.New(`not a JWK Set: no "keys" array`)
	}
	ks = &jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(*raw.Keys))}
	for _, entry := range *raw.Keys {
		// Read the members with go-jose's own decoder, which matches member
		// names exactly and refuses duplicates: what is said about a key
		// must come from the members go-jose reads.
		var head struct {
			Kty    string              `json:"kty"`
			Crv    string              `json:"crv"`
			Kid    string              `json:"kid"`
			Use    string              `json:"use"`
			Alg    string              `json:"alg"`
			KeyOps josejson.RawMessage `json:"key_ops"`
		}
		if josejson.Unmarshal(entry, &head) != nil {
			// Keep the kid where it can be read on its own, so that the
			// entry can be named: the same decoder refuses an entry that
			// states it twice.
			var id struct {
				Kid string `json:"kid"`
			}
			if josejson.Unmarshal(entry, &id) != nil {
				id.Kid = ""
			}
			skipped = append(skipped, skippedKey{kid: id.Kid, reason: "not a JWK"})
			continue
		}
		skip := func(reason string) {
			skipped = append(skipped, skippedKey{kid: head.Kid, kty: head.Kty, crv: head.Crv, reason: reason})
		}
		var key jose.JSONWebKey
		if keyErr := json.Unmarshal(entry, &key); keyErr != nil {
			if unsupportedKey(head.Kty, head.Crv, head.Alg, keyErr) {
				skip("unsupported key type")
				continue
			}
			reason := keyErr.Error()
			if len(reason) > maxSkipReason {
				reason = reason[:maxSkipReason]
			}
			skip("malformed: " + reason)
			continue
		}
		switch {
		case !key.IsPublic():
			skip("not a public key")
		case weakRSAKey(key.Key):
			skip(fmt.Sprintf("RSA modulus shorter than %d bits", minRSABits))
		case head.Use != "" && head.Use != "sig":
			skip(fmt.Sprintf("use is %q, not \"sig\"", head.Use))
		case head.Alg != "" && !algFitsKey(head.Alg, key.Key):
			skip(fmt.Sprintf("alg %q is not a signature algorithm of this key", head.Alg))
		case head.KeyOps != nil && !keyOpsAllowVerify(head.KeyOps):
			skip(`key_ops is not a list that includes "verify"`)
		default:
			ks.Keys = append(ks.Keys, key)
		}
	}
	if len(ks.Keys) == 0 {
		if len(skipped) == 0 {
			return nil, nil, errors.New("the JWK Set is empty")
		}
		return nil, nil, fmt.Errorf("the JWK Set has no usable key (%s)", skippedReport(skipped))
	}
	return ks, skipped, nil
}

// minRSABits is the smallest RSA modulus a signature is verified with (RFC
// 7518 section 3.3). It also refuses degenerate moduli, which go-jose reads.
const minRSABits = 2048

func weakRSAKey(key any) bool {
	k, ok := key.(*rsa.PublicKey)
	return ok && (k.N == nil || k.N.BitLen() < minRSABits)
}

// algFitsKey reports whether alg is a signature algorithm that a key of
// this type and curve verifies. A key that declares another "alg" (a key
// agreement algorithm, or a signature algorithm of another key type) verifies
// no token.
func algFitsKey(alg string, key any) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		switch alg {
		case "ES256":
			return k.Curve == elliptic.P256()
		case "ES384":
			return k.Curve == elliptic.P384()
		case "ES512":
			return k.Curve == elliptic.P521()
		}
	case ed25519.PublicKey:
		return alg == "EdDSA"
	case *mldsa.PublicKey:
		// The parameter set is the algorithm (RFC 9964): "ML-DSA-65".
		return alg == k.Parameters().String()
	case *rsa.PublicKey:
		switch alg {
		case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
			return true
		}
	}
	return false
}

// keyOpsAllowVerify reports whether a "key_ops" member that is present is a
// list of strings that includes "verify". A null or any other value is not.
func keyOpsAllowVerify(raw josejson.RawMessage) bool {
	var ops []string
	if josejson.Unmarshal(raw, &ops) != nil || ops == nil {
		return false
	}
	for _, op := range ops {
		if op == "verify" {
			return true
		}
	}
	return false
}

// unsupportedKey reports whether err, from decoding a JWK with the given kty
// and crv, means "a kind of key go-jose does not support" and not "a
// malformed key". For the key types that take a curve the answer comes from
// the curve the key names: a key without one is malformed. Any other kty is
// unsupported when go-jose says so (ErrUnsupportedKeyType); a key without a
// kty gets another error and is malformed.
func unsupportedKey(kty, crv, alg string, err error) bool {
	switch kty {
	case "EC":
		switch crv {
		case "", "P-256", "P-384", "P-521":
			return false
		}
		return true
	case "OKP":
		return crv != "" && crv != "Ed25519"
	case "AKP":
		// An AKP key's alg is its kind (RFC 9964). The ML-DSA parameter
		// sets are supported, so such a key that does not decode is
		// malformed, as is a key without an alg; a key of any other alg is
		// of an unsupported kind.
		return alg != "" && !strings.HasPrefix(alg, "ML-DSA-")
	case "RSA", "oct":
		return false
	}
	return errors.Is(err, jose.ErrUnsupportedKeyType)
}
