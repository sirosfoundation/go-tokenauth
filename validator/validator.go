// Package validator provides framework-agnostic token validation for both
// new-style asymmetric access tokens and legacy HMAC tokens.
package validator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/sirosfoundation/go-tokenauth/claims"
	"github.com/sirosfoundation/go-tokenauth/jwks"
	"github.com/sirosfoundation/go-tokenauth/revocation"
)

var rfc1123LabelPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// Config configures the token validator.
type Config struct {
	// JWKSURL is the AS's JWKS endpoint (e.g. "https://as.example.com/.well-known/jwks.json").
	// Required for new-style token validation.
	JWKSURL string

	// JWKSRefresh is the background refresh interval for JWKS keys. Default: 5m.
	JWKSRefresh time.Duration

	// TenantID is a static, operator-configured tenant identifier for this
	// Validator's deployment. It is NOT derived from any JWT claim (unlike
	// the per-request routing tenant extracted from an incoming token — see
	// jwks.ContextWithTenantID) and is used only as the X-Tenant-ID fallback
	// for the JWKS fetcher's background refresh, which has no per-call
	// tenant of its own. Optional; leave empty if the JWKS endpoint isn't
	// tenant-aware or this deployment is single-tenant.
	TenantID string

	// Issuer is the expected "iss" claim value.
	Issuer string

	// Audiences lists the accepted "aud" values (this service's identifiers).
	Audiences []string

	// Legacy contains configuration for legacy HMAC token validation.
	Legacy LegacyConfig

	// Revocation is an optional revocation checker. If nil, no revocation checking.
	Revocation revocation.Checker

	// Leeway for time-based claim validation. Default: 5s.
	Leeway time.Duration

	// Algorithms lists the signature algorithms accepted on asymmetric
	// access tokens, by their JWS "alg" value. Empty means every algorithm
	// of SupportedAlgorithms. A name that is not one of those accepts
	// nothing; a list of such names alone refuses every asymmetric token.
	// Legacy HMAC tokens are governed by Legacy, not by this list.
	Algorithms []string
}

// SupportedAlgorithms returns the JWS "alg" values an asymmetric access token
// may be signed with: ECDSA on the NIST curves, Ed25519, and ML-DSA (RFC
// 9964). The key decides: a token verifies only with a key of its
// algorithm's own kind (the curve of an EC key, the parameter set of an
// ML-DSA key).
func SupportedAlgorithms() []string {
	out := make([]string, len(supportedAlgorithms))
	for i, a := range supportedAlgorithms {
		out[i] = string(a)
	}
	return out
}

var supportedAlgorithms = []gojose.SignatureAlgorithm{
	gojose.ES256, gojose.ES384, gojose.ES512, gojose.EdDSA,
	gojose.MLDSA44, gojose.MLDSA65, gojose.MLDSA87,
}

// acceptedAlgorithms is the configured list restricted to the supported
// algorithms, or all of them for an empty list.
func acceptedAlgorithms(configured []string) []gojose.SignatureAlgorithm {
	if len(configured) == 0 {
		return supportedAlgorithms
	}
	out := []gojose.SignatureAlgorithm{}
	for _, a := range supportedAlgorithms {
		if slices.Contains(configured, string(a)) {
			out = append(out, a)
		}
	}
	return out
}

// LegacyConfig configures legacy HMAC token validation during the sunset period.
type LegacyConfig struct {
	// Enabled controls whether legacy tokens are accepted.
	Enabled bool

	// HMACSecret is the shared secret for validating legacy HMAC tokens.
	HMACSecret []byte

	// Issuers lists accepted legacy issuers.
	Issuers []string
}

// Validator validates both new-style and legacy tokens.
type Validator struct {
	cfg     Config
	fetcher *jwks.Fetcher
	// algorithms is Config.Algorithms resolved (see acceptedAlgorithms).
	algorithms []gojose.SignatureAlgorithm
}

// New creates a Validator. Call Start() to begin background JWKS refresh.
func New(cfg Config) *Validator {
	if cfg.Leeway == 0 {
		cfg.Leeway = 5 * time.Second
	}

	var fetcher *jwks.Fetcher
	if cfg.JWKSURL != "" {
		fetcher = jwks.NewFetcher(cfg.JWKSURL, cfg.JWKSRefresh, nil, cfg.TenantID)
	}

	return &Validator{
		cfg:        cfg,
		fetcher:    fetcher,
		algorithms: acceptedAlgorithms(cfg.Algorithms),
	}
}

// Start begins background JWKS key refresh. Call Stop() when done.
func (v *Validator) Start(ctx context.Context) {
	if v.fetcher != nil {
		v.fetcher.Start(ctx)
	}
}

// Stop halts background JWKS refresh.
func (v *Validator) Stop() {
	if v.fetcher != nil {
		v.fetcher.Stop()
	}
}

// Validate parses and validates a raw JWT token string.
// It auto-detects the token type from the JWT header algorithm.
func (v *Validator) Validate(ctx context.Context, rawToken string) (*claims.Result, error) {
	// Peek at the JWT header to determine the algorithm without verifying.
	tok, err := gojwt.Parse(rawToken, func(_ *gojwt.Token) (interface{}, error) {
		return nil, fmt.Errorf("inspection only")
	}, gojwt.WithoutClaimsValidation())

	// Even if parsing "fails" (due to our dummy key func), we can inspect the header.
	alg := ""
	if tok != nil {
		if a, ok := tok.Header["alg"].(string); ok {
			alg = a
		}
	}
	if alg == "" && err != nil {
		return nil, fmt.Errorf("tokenauth: failed to parse token header: %w", err)
	}

	switch alg {
	case "HS256", "HS384", "HS512":
		if !v.cfg.Legacy.Enabled {
			return nil, fmt.Errorf("tokenauth: legacy tokens are disabled")
		}
		return v.validateLegacy(rawToken)
	}
	switch {
	case slices.Contains(v.algorithms, gojose.SignatureAlgorithm(alg)):
		return v.validateAsymmetric(ctx, rawToken)
	case slices.Contains(supportedAlgorithms, gojose.SignatureAlgorithm(alg)):
		return nil, fmt.Errorf("tokenauth: algorithm %q is not accepted here", alg)
	default:
		return nil, fmt.Errorf("tokenauth: unsupported algorithm %q", alg)
	}
}

// validateAsymmetric validates a token signed with one of v.algorithms.
func (v *Validator) validateAsymmetric(ctx context.Context, rawToken string) (*claims.Result, error) {
	if v.fetcher == nil {
		return nil, fmt.Errorf("tokenauth: JWKS not configured")
	}

	// Checked before any JWKS fetch: an empty configured audience list is a
	// configuration error (see below for why), and checking it up front
	// means a misconfigured validator refuses immediately rather than
	// still performing a network fetch — and creating a tenant-cache
	// entry — keyed by the unverified, attacker-supplied routing claim
	// extracted further down, for every distinct tenant an attacker cares
	// to send, before eventually failing anyway.
	if len(v.cfg.Audiences) == 0 {
		return nil, fmt.Errorf("tokenauth: no audiences configured; refusing to validate without an audience restriction")
	}

	tok, err := jwt.ParseSigned(rawToken, v.algorithms)
	if err != nil {
		return nil, fmt.Errorf("tokenauth: failed to parse token: %w", err)
	}

	// Get kid from header.
	if len(tok.Headers) == 0 {
		return nil, fmt.Errorf("tokenauth: token has no headers")
	}
	kid := tok.Headers[0].KeyID
	if kid == "" {
		return nil, fmt.Errorf("tokenauth: token missing kid header")
	}

	if tenantID := issuerRequestTenantID(rawToken); tenantID != "" {
		ctx = jwks.ContextWithTenantID(ctx, tenantID)
	}

	keys, err := v.fetcher.GetKey(ctx, kid)
	if err != nil {
		return nil, fmt.Errorf("tokenauth: key lookup failed: %w", err)
	}

	var ac claims.AccessTokenClaims
	if err := verifyWithKeys(tok, keys, &ac); err != nil {
		return nil, fmt.Errorf("tokenauth: signature verification failed: %w", err)
	}

	// Validate standard claims. (The empty-Audiences config-error check
	// happens up front, before the JWKS fetch — see the top of this
	// function. go-jose's jwt.Expected would otherwise treat an empty
	// AnyAudience as "don't check audience at all", which would fail
	// open.)
	expected := jwt.Expected{
		Issuer:      v.cfg.Issuer,
		AnyAudience: v.cfg.Audiences,
		Time:        time.Now(),
	}
	if err := ac.ValidateWithLeeway(expected, v.cfg.Leeway); err != nil {
		return nil, fmt.Errorf("tokenauth: claim validation failed: %w", err)
	}

	// Revocation check.
	if v.cfg.Revocation != nil && ac.ID != "" {
		if v.cfg.Revocation.IsRevoked(ctx, ac.ID) {
			return nil, fmt.Errorf("tokenauth: token revoked")
		}
	}

	return &claims.Result{
		UserID:   ac.Subject,
		TenantID: ac.TenantID,
		TAC:      ac.TAC,
		ACR:      ac.ACR,
		JTI:      ac.ID,
		Mode:     claims.ModeSession,
		Audience: []string(ac.Audience),
	}, nil
}

// maxKeysPerKid bounds how many keys published under one kid are tried for a
// token. Two share a kid while a key is replaced; more is not a rollover.
const maxKeysPerKid = 4

// verifyWithKeys verifies tok with the keys published under its kid and
// decodes its claims into dest. A key set may carry more than one key under a
// kid, for example the current key and its successor of another algorithm
// while an authorization server changes algorithm; each is tried, where
// go-jose given the set would use the first only. A key that declares an
// "alg" verifies tokens of that algorithm only (RFC 7517 section 4.4).
func verifyWithKeys(tok *jwt.JSONWebToken, keys []gojose.JSONWebKey, dest *claims.AccessTokenClaims) error {
	alg := tok.Headers[0].Algorithm
	err := fmt.Errorf("no key for algorithm %q under this kid", alg)
	tried := 0
	for i := range keys {
		key := &keys[i]
		if key.Algorithm != "" && key.Algorithm != alg {
			continue
		}
		if tried == maxKeysPerKid {
			break
		}
		tried++
		var ac claims.AccessTokenClaims
		if err = tok.Claims(key.Key, &ac); err == nil {
			*dest = ac
			return nil
		}
	}
	return err
}

// LegacyTokenClaims are the claims in a legacy all-in-one HMAC token.
type LegacyTokenClaims struct {
	gojwt.RegisteredClaims
	UserID   string `json:"user_id"`
	DID      string `json:"did,omitempty"`
	TenantID string `json:"tenant_id"`
}

// validateLegacy validates a legacy HMAC-signed token.
func (v *Validator) validateLegacy(rawToken string) (*claims.Result, error) {
	// Audience validation is mandatory: an empty configured audience list is
	// a configuration error, not permission to skip the check (omitting
	// gojwt.WithAudience entirely disables audience enforcement, which
	// would fail open).
	if len(v.cfg.Audiences) == 0 {
		return nil, fmt.Errorf("tokenauth: no audiences configured; refusing to validate without an audience restriction")
	}

	// Legacy.Issuers is the source of truth for which issuers legacy tokens
	// may carry. Callers that only set the shared Config.Issuer (used by the
	// asymmetric path) without duplicating it into Legacy.Issuers still get
	// an issuer check here rather than silently having none.
	issuers := v.cfg.Legacy.Issuers
	if len(issuers) == 0 && v.cfg.Issuer != "" {
		issuers = []string{v.cfg.Issuer}
	}
	if len(issuers) == 0 {
		return nil, fmt.Errorf("tokenauth: no legacy issuers configured; refusing to validate without an issuer restriction")
	}

	opts := []gojwt.ParserOption{
		gojwt.WithLeeway(v.cfg.Leeway),
		// A single call with all configured audiences: golang-jwt v5's
		// WithAudience REPLACES the parser's expected-audience set on every
		// call rather than accumulating, so calling it once per audience in
		// a loop silently dropped every audience but the last.
		gojwt.WithAudience(v.cfg.Audiences...),
		// Deliberately NOT using gojwt.WithIssuer here: it only supports a
		// single exact issuer and enforces it inside ParseWithClaims itself,
		// which would hard-reject a token using any accepted issuer other
		// than issuers[0] before the manual multi-issuer check below ever
		// runs. Issuer membership is checked manually after parsing instead,
		// uniformly for one or many configured issuers.
	}

	token, err := gojwt.ParseWithClaims(rawToken, &LegacyTokenClaims{}, func(t *gojwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*gojwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("tokenauth: unexpected signing method: %v", t.Header["alg"])
		}
		return v.cfg.Legacy.HMACSecret, nil
	}, opts...)
	if err != nil {
		return nil, fmt.Errorf("tokenauth: legacy token validation failed: %w", err)
	}

	lc, ok := token.Claims.(*LegacyTokenClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("tokenauth: invalid legacy token claims")
	}

	issuerOK := false
	for _, iss := range issuers {
		if lc.Issuer == iss {
			issuerOK = true
			break
		}
	}
	if !issuerOK {
		return nil, fmt.Errorf("tokenauth: legacy token issuer %q not accepted", lc.Issuer)
	}

	return &claims.Result{
		UserID:   lc.UserID,
		DID:      lc.DID,
		TenantID: lc.TenantID,
		JTI:      lc.ID,
		Mode:     claims.ModeLegacy,
		Audience: []string(lc.Audience),
	}, nil
}

type issuerRoutingClaims struct {
	Tenant   string `json:"tenant"`
	TenantID string `json:"tenant_id"`
}

func issuerRequestTenantID(rawToken string) string {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return ""
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}

	var rc issuerRoutingClaims
	if err := json.Unmarshal(payload, &rc); err != nil {
		return ""
	}

	if rc.Tenant != "" {
		if rfc1123LabelPattern.MatchString(rc.Tenant) {
			return rc.Tenant
		}
		return ""
	}

	if rc.TenantID != "" && rfc1123LabelPattern.MatchString(rc.TenantID) {
		return rc.TenantID
	}

	return ""
}
