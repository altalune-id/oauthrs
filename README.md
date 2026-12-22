# oauthrs

[![CI](https://github.com/altalune-id/oauthrs/actions/workflows/ci.yml/badge.svg)](https://github.com/altalune-id/oauthrs/actions/workflows/ci.yml)
[![CodeQL](https://github.com/altalune-id/oauthrs/actions/workflows/codeql.yml/badge.svg)](https://github.com/altalune-id/oauthrs/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/altalune-id/oauthrs?sort=semver)](https://github.com/altalune-id/oauthrs/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/altalune-id/oauthrs.svg)](https://pkg.go.dev/github.com/altalune-id/oauthrs)
[![Go](https://img.shields.io/github/go-mod/go-version/altalune-id/oauthrs)](go.mod)
[![License](https://img.shields.io/github/license/altalune-id/oauthrs)](LICENSE)

A small OAuth 2.0 resource server for Go.

## Features

- JWT access tokens (RFC 9068), verified against the issuer's JWKS
- Introspection for opaque tokens (RFC 7662, `Config.Introspection`)
- Bearer challenges (RFC 6750) and per-route scope checks
- Protected resource metadata (RFC 9728): serve it and parse it
- Typed errors: `IsMissingTokenError`, `IsExpiredTokenError`, `IsInsufficientScopeError` and more

## Install

```sh
go get github.com/altalune-id/oauthrs
```

## Usage

```go
const resource = "https://notes.example/mcp"

v, _ := oauthrs.New(oauthrs.Config{Issuer: "https://auth.example/p/acme", Audience: resource})
metadata, _ := oauthrs.MetadataURL(resource)

h := oauthrs.Middleware(v, metadata)(oauthrs.RequireScope(metadata, "notes:read")(tool))
```

| Need | Use |
| --- | --- |
| Read the verified token in a handler | `oauthrs.FromContext(r.Context())` |
| Serve `/.well-known/oauth-protected-resource` | `MetadataHandler` |
| Log or count rejected requests | `Middleware(v, metadata, oauthrs.OnError(fn))` |

Runnable examples: [pkg.go.dev](https://pkg.go.dev/github.com/altalune-id/oauthrs#pkg-examples).

## Dependencies

The standard library, `golang.org/x/sync`, `go-jose` and [`oidcrp`](https://github.com/altalune-id/oidcrp).

## Versioning

[Semantic versioning](https://semver.org). Before v1.0.0, a minor release may change the API; each change is listed in the [release notes](https://github.com/altalune-id/oauthrs/releases).

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE).
