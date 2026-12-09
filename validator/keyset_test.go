package validator

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/sirosfoundation/go-tokenauth/claims"
)

// serveJWKS serves body as the key set and returns a started Validator on it.
func serveJWKS(t *testing.T, body []byte) *Validator {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(ts.Close)
	v := New(Config{JWKSURL: ts.URL, Issuer: "test-issuer", Audiences: []string{"api"}})
	v.Start(context.Background())
	t.Cleanup(v.Stop)
	return v
}

// signToken issues an access token signed by key as alg, under kid.
func signToken(t *testing.T, alg gojose.SignatureAlgorithm, key crypto.Signer, kid string) string {
	t.Helper()
	sig, err := gojose.NewSigner(gojose.SigningKey{Algorithm: alg, Key: key},
		(&gojose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := jwt.Signed(sig).Claims(claims.AccessTokenClaims{Claims: jwt.Claims{
		ID: "jti-1", Issuer: "test-issuer", Subject: "user-1", Audience: jwt.Audience{"api"},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(2 * time.Minute)),
	}}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func mustKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustJWKS(t *testing.T, keys ...gojose.JSONWebKey) []byte {
	t.Helper()
	b, err := json.Marshal(gojose.JSONWebKeySet{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// While an authorization server changes algorithm it may publish the current
// key and its successor under one kid. A token of either verifies; go-jose
// given the set would try the first key only.
func TestValidator_TwoKeysUnderOneKid(t *testing.T) {
	oldKey, newKey, stranger := mustKey(t, elliptic.P256()), mustKey(t, elliptic.P384()), mustKey(t, elliptic.P384())
	for name, declareAlg := range map[string]bool{"keys declare alg": true, "keys declare no alg": false} {
		t.Run(name, func(t *testing.T) {
			first := gojose.JSONWebKey{Key: oldKey.Public(), KeyID: "shared", Use: "sig"}
			second := gojose.JSONWebKey{Key: newKey.Public(), KeyID: "shared", Use: "sig"}
			if declareAlg {
				first.Algorithm, second.Algorithm = "ES256", "ES384"
			}
			v := serveJWKS(t, mustJWKS(t, first, second))
			if _, err := v.Validate(context.Background(), signToken(t, gojose.ES256, oldKey, "shared")); err != nil {
				t.Errorf("token of the first key: %v", err)
			}
			if _, err := v.Validate(context.Background(), signToken(t, gojose.ES384, newKey, "shared")); err != nil {
				t.Errorf("token of the second key: %v", err)
			}
			if _, err := v.Validate(context.Background(), signToken(t, gojose.ES384, stranger, "shared")); err == nil {
				t.Error("a token of a key that is not published was accepted")
			}
		})
	}
}

// A key that declares an "alg" verifies tokens of that algorithm only. A key
// declared for an algorithm its type cannot sign with is left out of the key
// set, so its tokens are refused with that reason.
func TestValidator_KeyAlgIsHonoured(t *testing.T) {
	key, other := mustKey(t, elliptic.P256()), mustKey(t, elliptic.P256())
	token := signToken(t, gojose.ES256, key, "k")
	usable := gojose.JSONWebKey{Key: other.Public(), KeyID: "other", Use: "sig"}

	declared := serveJWKS(t, mustJWKS(t, usable, gojose.JSONWebKey{Key: key.Public(), KeyID: "k", Algorithm: "ES384"}))
	_, err := declared.Validate(context.Background(), token)
	if err == nil || !strings.Contains(err.Error(), `alg "ES384" is not a signature algorithm of this key`) {
		t.Errorf("an ES256 token under a P-256 key declared for ES384: %v", err)
	}
	matching := serveJWKS(t, mustJWKS(t, usable, gojose.JSONWebKey{Key: key.Public(), KeyID: "k", Algorithm: "ES256"}))
	if _, err := matching.Validate(context.Background(), token); err != nil {
		t.Errorf("an ES256 token under a key declared for ES256: %v", err)
	}

	// The check at verification, on keys as the fetcher never hands them out.
	tok, err := jwt.ParseSigned(token, []gojose.SignatureAlgorithm{gojose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var ac claims.AccessTokenClaims
	err = verifyWithKeys(tok, []gojose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "ES384"}}, &ac)
	if err == nil || !strings.Contains(err.Error(), `no key for algorithm "ES256"`) {
		t.Errorf("verifyWithKeys with a key declared for ES384: %v", err)
	}
	if err := verifyWithKeys(tok, []gojose.JSONWebKey{{Key: key.Public(), KeyID: "k"}}, &ac); err != nil {
		t.Errorf("verifyWithKeys with a key that declares no alg: %v", err)
	}
}

// A token signed with a key that is published for encryption is refused; the
// same key published for signatures is accepted.
func TestValidator_EncryptionKeyDoesNotVerify(t *testing.T) {
	key, other := mustKey(t, elliptic.P256()), mustKey(t, elliptic.P256())
	token := signToken(t, gojose.ES256, key, "k")
	sigOther := gojose.JSONWebKey{Key: other.Public(), KeyID: "other", Use: "sig"}

	enc := serveJWKS(t, mustJWKS(t, sigOther, gojose.JSONWebKey{Key: key.Public(), KeyID: "k", Use: "enc"}))
	_, err := enc.Validate(context.Background(), token)
	if err == nil || !strings.Contains(err.Error(), `use is "enc"`) {
		t.Errorf("a token under an encryption key: %v", err)
	}
	sig := serveJWKS(t, mustJWKS(t, sigOther, gojose.JSONWebKey{Key: key.Public(), KeyID: "k", Use: "sig"}))
	if _, err := sig.Validate(context.Background(), token); err != nil {
		t.Errorf("a token under a signature key: %v", err)
	}
}

// At most maxKeysPerKid keys under a kid are tried.
func TestValidator_BoundsKeysTriedPerKid(t *testing.T) {
	signer := mustKey(t, elliptic.P256())
	var keys []gojose.JSONWebKey
	for i := 0; i < maxKeysPerKid; i++ {
		keys = append(keys, gojose.JSONWebKey{Key: mustKey(t, elliptic.P256()).Public(), KeyID: "k"})
	}
	token := signToken(t, gojose.ES256, signer, "k")

	last := append(append([]gojose.JSONWebKey{}, keys[:maxKeysPerKid-1]...), gojose.JSONWebKey{Key: signer.Public(), KeyID: "k"})
	if _, err := serveJWKS(t, mustJWKS(t, last...)).Validate(context.Background(), token); err != nil {
		t.Errorf("the signing key as number %d: %v", maxKeysPerKid, err)
	}
	beyond := append(append([]gojose.JSONWebKey{}, keys...), gojose.JSONWebKey{Key: signer.Public(), KeyID: "k"})
	if _, err := serveJWKS(t, mustJWKS(t, beyond...)).Validate(context.Background(), token); err == nil {
		t.Errorf("the signing key as number %d was tried", maxKeysPerKid+1)
	}
}
