package validator

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"

	gojose "github.com/go-jose/go-jose/v4"
)

// algKey returns a fresh signing key for a JWS algorithm.
func algKey(t *testing.T, alg string) crypto.Signer {
	t.Helper()
	switch alg {
	case "ES256":
		return mustKey(t, elliptic.P256())
	case "ES384":
		return mustKey(t, elliptic.P384())
	case "ES512":
		return mustKey(t, elliptic.P521())
	case "EdDSA":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return priv
	}
	params := map[string]mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()}
	p, ok := params[alg]
	if !ok {
		t.Fatalf("no key for %q", alg)
	}
	key, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func jwkOf(key crypto.Signer, kid string) gojose.JSONWebKey {
	return gojose.JSONWebKey{Key: key.Public(), KeyID: kid, Use: "sig"}
}

// A token of every supported algorithm validates with a key of its own kind,
// and not once its signature is changed.
func TestValidate_EverySupportedAlgorithm(t *testing.T) {
	want := "ES256 ES384 ES512 EdDSA ML-DSA-44 ML-DSA-65 ML-DSA-87"
	if got := strings.Join(SupportedAlgorithms(), " "); got != want {
		t.Fatalf("SupportedAlgorithms() = %q, want %q", got, want)
	}
	for _, alg := range SupportedAlgorithms() {
		t.Run(alg, func(t *testing.T) {
			key := algKey(t, alg)
			v := serveJWKS(t, mustJWKS(t, jwkOf(key, "k1")))
			token := signToken(t, gojose.SignatureAlgorithm(alg), key, "k1")
			res, err := v.Validate(context.Background(), token)
			if err != nil || res.UserID != "user-1" {
				t.Fatalf("Validate: %+v, %v", res, err)
			}
			tail := "AAAA"
			if strings.HasSuffix(token, tail) {
				tail = "BBBB"
			}
			if _, err := v.Validate(context.Background(), token[:len(token)-4]+tail); err == nil {
				t.Error("a token with a changed signature validated")
			}
			// Signed by another key of the same algorithm.
			if _, err := v.Validate(context.Background(), signToken(t, gojose.SignatureAlgorithm(alg), algKey(t, alg), "k1")); err == nil {
				t.Error("a token signed by another key validated")
			}
		})
	}
}

// A token verifies only with a key of its algorithm's own kind: the kid's key
// of another curve, parameter set or type refuses it.
func TestValidate_AlgorithmMustFitTheKey(t *testing.T) {
	for _, tc := range []struct{ tokenAlg, keyAlg string }{
		{"ES512", "ES256"}, {"ES256", "ES512"}, {"ES384", "ES512"},
		{"ML-DSA-44", "ML-DSA-65"}, {"ML-DSA-87", "ML-DSA-65"},
		{"ML-DSA-65", "ES256"}, {"ES256", "ML-DSA-65"}, {"EdDSA", "ML-DSA-44"}, {"ML-DSA-44", "EdDSA"},
	} {
		t.Run(tc.tokenAlg+" token, "+tc.keyAlg+" key", func(t *testing.T) {
			// The key set publishes a key of keyAlg under the kid; the
			// token is validly signed as tokenAlg by a key the set lacks.
			v := serveJWKS(t, mustJWKS(t, jwkOf(algKey(t, tc.keyAlg), "k1")))
			token := signToken(t, gojose.SignatureAlgorithm(tc.tokenAlg), algKey(t, tc.tokenAlg), "k1")
			if _, err := v.Validate(context.Background(), token); err == nil {
				t.Error("validated")
			}
		})
	}
}

// Config.Algorithms narrows the accepted algorithms; a name that is not
// supported accepts nothing.
func TestValidate_ConfiguredAlgorithms(t *testing.T) {
	keys := map[string]crypto.Signer{}
	var set []gojose.JSONWebKey
	for _, alg := range SupportedAlgorithms() {
		keys[alg] = algKey(t, alg)
		set = append(set, jwkOf(keys[alg], alg))
	}
	base := serveJWKS(t, mustJWKS(t, set...))
	for _, tc := range []struct {
		name     string
		list     []string
		accepted string
	}{
		{"empty list", nil, "ES256 ES384 ES512 EdDSA ML-DSA-44 ML-DSA-65 ML-DSA-87"},
		{"ES256 only", []string{"ES256"}, "ES256"},
		{"ML-DSA-65 and ES512", []string{"ML-DSA-65", "ES512"}, "ES512 ML-DSA-65"},
		{"unsupported names only", []string{"RS256", "HS256", "none", "es256"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base.cfg
			cfg.Algorithms = tc.list
			v := New(cfg)
			var accepted []string
			for _, alg := range SupportedAlgorithms() {
				_, err := v.Validate(context.Background(), signToken(t, gojose.SignatureAlgorithm(alg), keys[alg], alg))
				if err == nil {
					accepted = append(accepted, alg)
				} else if !strings.Contains(err.Error(), "is not accepted here") {
					t.Errorf("%s: %v", alg, err)
				}
			}
			if got := strings.Join(accepted, " "); got != tc.accepted {
				t.Errorf("accepted %q, want %q", got, tc.accepted)
			}
		})
	}
}

// The published key itself signs, under the header of another algorithm: the
// signature is genuine and has the claimed algorithm's size, so only the
// binding of an algorithm to its curve refuses it.
func TestValidate_PublishedKeyUnderAnotherECAlgorithm(t *testing.T) {
	curves := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}
	hashes := map[string]crypto.Hash{"ES256": crypto.SHA256, "ES384": crypto.SHA384, "ES512": crypto.SHA512}
	sizes := map[string]int{"ES256": 32, "ES384": 48, "ES512": 66}
	for _, tc := range []struct{ keyAlg, claimed string }{
		// A larger algorithm claimed for a smaller curve: r and s fit its
		// width. (The other way round they do not fit at all.)
		{"ES256", "ES512"}, {"ES256", "ES384"}, {"ES384", "ES512"},
		{"ES256", "ES256"}, {"ES384", "ES384"}, {"ES512", "ES512"}, // the control: the key's own algorithm validates
	} {
		t.Run(tc.keyAlg+" key, "+tc.claimed+" header", func(t *testing.T) {
			key := mustKey(t, curves[tc.keyAlg])
			v := serveJWKS(t, mustJWKS(t, jwkOf(key, "k1")))

			// Re-sign a well-formed token's claims with the published
			// key, as the claimed algorithm: its hash, and r and s
			// padded to its width.
			parts := strings.Split(signToken(t, gojose.SignatureAlgorithm(tc.keyAlg), key, "k1"), ".")
			header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + tc.claimed + `","kid":"k1","typ":"JWT"}`))
			input := header + "." + parts[1]
			h := hashes[tc.claimed].New()
			h.Write([]byte(input))
			r, s, err := ecdsa.Sign(rand.Reader, key, h.Sum(nil))
			if err != nil {
				t.Fatal(err)
			}
			sig := make([]byte, 2*sizes[tc.claimed])
			r.FillBytes(sig[:sizes[tc.claimed]])
			s.FillBytes(sig[sizes[tc.claimed]:])
			token := input + "." + base64.RawURLEncoding.EncodeToString(sig)

			_, err = v.Validate(context.Background(), token)
			if own := tc.keyAlg == tc.claimed; (err == nil) != own {
				t.Errorf("err = %v, the key's own algorithm = %v", err, own)
			}
		})
	}
}
