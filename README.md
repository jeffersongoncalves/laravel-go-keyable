# Laravel Go Keyable

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-keyable?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-keyable/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-keyable/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-keyable/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-keyable?style=flat-square)](LICENSE.md)

API keys for any model of a [Laravel for Go](https://go.laravel.com) app: hashed keys in an `api_keys` table, shown in plain text only once, and middleware that authenticates a request by its key and records when the key was last used.

Go take on [givebutter/laravel-keyable](https://github.com/givebutter/laravel-keyable). Go has no model classes, so the owner of a key is a `Subject`: its table and its id. The table is the morph type stored in `api_keys.keyable_type`.

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-keyable
```

```go
import "github.com/jeffersongoncalves/laravel-go-keyable"

laravel.Options{
	Packages: []laravel.Package{keyable.New()},
}
```

The package registers the `api_keys` migration. Run `laravel migrate`.

| Env | Default | |
|---|---|---|
| `KEYABLE_MODE` | `header` | `header` reads the `KEYABLE_KEY` header, `bearer` reads `Authorization: Bearer <key>` |
| `KEYABLE_KEY` | `X-Authorization` | header read in `header` mode |
| `KEYABLE_ALLOW_EMPTY_MODELS` | `false` | accept keys that belong to no model |

Code overrides run after the environment: `keyable.New(func(c *keyable.Config) { c.Mode = keyable.ModeBearer })`.

## Usage

```go
owner := keyable.Of("users", user.ID)
k, plain, err := keyable.Create(ctx, &owner, "CI") // nil owner = a key of no model
// show plain ("<id>|<secret>") once: only its SHA-256 hash is stored

k, err = keyable.Find(ctx, plain)             // keyable.ErrInvalidKey when unknown, revoked or wrong
keys, err := keyable.KeysOf(ctx, owner)        // live keys, newest first
err = keyable.Revoke(ctx, k.ID)                // soft delete: stops working at once
owner, ok := k.Keyable()
```

### Middleware

```go
route.Get("/api/orders", orders).Middleware(keyable.Authenticate{})

func orders(r *web.Request) *web.Response {
	k, _ := keyable.Current(r)
	owner, _ := k.Keyable()
	// ...
}
```

A missing, wrong or revoked key gets `401` with `{"errors":[{"message":"Unauthorized"}]}`. So does a key whose model row no longer exists, or a key without a model unless `KEYABLE_ALLOW_EMPTY_MODELS` is on. A valid key gets its `last_used_at` updated.

## Differences from the PHP package

- Model policies and the `keyable` relationship are left to the app: `Keyable()` returns the owner's table and id.
- Errors come back as `error` (`ErrInvalidKey` or a database failure), not `null`.

## Testing

```bash
go test ./...
```

## License

MIT. See [LICENSE.md](LICENSE.md).
