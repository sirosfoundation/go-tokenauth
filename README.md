# go-tokenauth

<div align="center">

[![CI](https://github.com/sirosfoundation/go-tokenauth/actions/workflows/ci.yml/badge.svg)](https://github.com/sirosfoundation/go-tokenauth/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/sirosfoundation/go-tokenauth.svg)](https://pkg.go.dev/github.com/sirosfoundation/go-tokenauth)
[![Go Report Card](https://goreportcard.com/badge/github.com/sirosfoundation/go-tokenauth)](https://goreportcard.com/report/github.com/sirosfoundation/go-tokenauth)
[![Go Version](https://img.shields.io/github/go-mod/go-version/sirosfoundation/go-tokenauth)](go.mod)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sirosfoundation/go-tokenauth/badge)](https://scorecard.dev/viewer/?uri=github.com/sirosfoundation/go-tokenauth)
[![License](https://img.shields.io/badge/License-BSD_2--Clause-orange.svg)](LICENSE)

</div>

Shared token validation library for SIROS AS-issued access tokens. Provides a single Go module that any service in the SIROS ecosystem can import to validate tokens, replacing per-service middleware duplication.

## Packages

| Package | Import | Description |
|---------|--------|-------------|
| `claims` | `github.com/sirosfoundation/go-tokenauth/claims` | TAC type, AccessTokenClaims, Result, AuthMode |
| `jwks` | `github.com/sirosfoundation/go-tokenauth/jwks` | JWKS fetcher with background refresh and key rotation |
| `validator` | `github.com/sirosfoundation/go-tokenauth/validator` | Dual-mode validator (asymmetric + legacy HMAC) |
| `revocation` | `github.com/sirosfoundation/go-tokenauth/revocation` | Revocation checker interface |
| `tokengin` | `github.com/sirosfoundation/go-tokenauth/tokengin` | Gin middleware (TokenAuth, MustHaveTAC) |

## Usage

```go
import (
    "github.com/sirosfoundation/go-tokenauth/validator"
    "github.com/sirosfoundation/go-tokenauth/tokengin"
)

// Create validator
v := validator.New(validator.Config{
    JWKSURL:   "https://as.example.com/.well-known/jwks.json",
    Issuer:    "https://as.example.com",
    Audiences: []string{"my-service"},
    Legacy: validator.LegacyConfig{
        Enabled:    true,
        HMACSecret: []byte(os.Getenv("HMAC_SECRET")),
        Issuers:    []string{"https://as.example.com"},
    },
})
v.Start(ctx)
defer v.Stop()

// Use as Gin middleware
router.Use(tokengin.TokenAuth(v))

// Require specific permissions
router.GET("/admin", tokengin.MustHaveTAC("a"), adminHandler)

// Access validated result in handlers
func handler(c *gin.Context) {
    result, _ := tokengin.GetResult(c)
    fmt.Println(result.UserID, result.TenantID, result.TAC)
}
```

## Development

```bash
make test       # Run tests
make lint       # Run linter
make coverage   # Generate coverage report
```

## Token algorithms

An access token may be signed with ES256, ES384, ES512, EdDSA (Ed25519), ML-DSA-44, ML-DSA-65 or ML-DSA-87 (RFC 9964, `AKP` keys). A token verifies only with a key of its algorithm's own kind: the curve of an EC key, the parameter set of an ML-DSA key.

`validator.Config.Algorithms` narrows the list for one relying party; empty accepts all of them. ML-DSA needs Go 1.27, which this module requires.

## Key sets

The validator keeps the keys of the authorization server's JWK Set that a token signature can be verified with, and leaves every other entry out without affecting the keys next to it (RFC 7517 section 5):

- keys of a type or curve it does not support (`OKP` Ed448, Brainpool curves, `AKP` keys of an algorithm other than ML-DSA), so an authorization server can publish a key of a new algorithm next to its current ones;
- keys that do not decode;
- keys that are not for verifying signatures (`use` other than `sig`, `key_ops` without `verify`, an `alg` that is not a signature algorithm of the key, RSA keys under 2048 bits, private and symmetric keys).

Left-out keys are logged at warning level through `log/slog`, once per tenant and again when the list changes. A token whose `kid` names such a key is refused, with the reason in the error.

A response that is not a JWK Set, or has no usable key, is a failed refresh: the cached keys stay in place.

Key sets are cached per tenant. A cached set older than the refresh interval is refreshed before it is used, so a key the authorization server withdraws stops verifying within one interval for every tenant. While the authorization server cannot be reached, the cached set stays in use. A fetch is bounded to 10 seconds, and after a failed refresh the cached set is used without another try for one refresh interval (at most 30 seconds).

Several keys may share a `kid`; each is tried (up to four). A key that declares an `alg` verifies tokens of that algorithm only.

## License

BSD 2-Clause — see [LICENSE](LICENSE).
