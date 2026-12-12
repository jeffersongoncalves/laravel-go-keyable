// Package keyable gives any model of a Laravel for Go app API keys: hashed keys in an
// api_keys table, shown in plain text only once, and middleware that authenticates a request
// by its key and records when the key was last used.
//
// A take on givebutter/laravel-keyable. Go has no model classes, so the owner of a key is a
// Subject: its table and its id. The table is also the morph type stored in keyable_type.
package keyable

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/schema"
	"go.laravel.com/web"
)

// Subject is the model that owns a key: its table (users) and its id.
type Subject struct {
	Table string
	ID    string
}

// Of returns the subject table/id; id is formatted with fmt.Sprint, so int, UUID and ULID keys fit.
func Of(table string, id any) Subject { return Subject{Table: table, ID: fmt.Sprint(id)} }

// ApiKey is one key. Key holds the SHA-256 hash of the secret, never the secret itself.
type ApiKey struct {
	ID          int64      `json:"id"`
	KeyableType *string    `json:"keyable_type"`
	KeyableID   *string    `json:"keyable_id"`
	Name        *string    `json:"name"`
	Key         string     `json:"-"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	DeletedAt   *time.Time `json:"deleted_at"`
}

func (ApiKey) TableName() string { return "api_keys" }

// Keyable returns the owner of the key, false for a key without one.
func (k ApiKey) Keyable() (Subject, bool) {
	if k.KeyableType == nil || k.KeyableID == nil {
		return Subject{}, false
	}
	return Subject{Table: *k.KeyableType, ID: *k.KeyableID}, true
}

// Migrations creates the api_keys table.
var Migrations = []db.Migration{{Name: "2026_12_12_400000_create_api_keys_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "api_keys", func(t *schema.Blueprint) {
		t.ID()
		t.String("keyable_type").Nullable()
		t.String("keyable_id").Nullable()
		t.String("name").Nullable()
		t.String("key").Length(64).Unique()
		t.Timestamp("last_used_at").Nullable()
		t.Timestamps()
		t.Timestamp("deleted_at").Nullable()
		t.Index("keyable_type", "keyable_id")
	})
}}}

// Mode says where the middleware reads the key.
const (
	ModeHeader = "header" // the Header header (default X-Authorization)
	ModeBearer = "bearer" // Authorization: Bearer <key>
)

// Config is the keyable configuration.
type Config struct {
	Mode   string // KEYABLE_MODE, default header
	Header string // KEYABLE_KEY, default X-Authorization
	// AllowEmptyModels accepts keys that belong to no model (KEYABLE_ALLOW_EMPTY_MODELS).
	AllowEmptyModels bool
}

// DefaultConfig returns header mode on X-Authorization.
func DefaultConfig() Config { return Config{Mode: ModeHeader, Header: "X-Authorization"} }

// Package installs the migration and the configuration.
type Package struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package; configure runs after the environment is read.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: configure, config: DefaultConfig()}
}

func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.Mode = env.String("KEYABLE_MODE", cfg.Mode)
	cfg.Header = env.String("KEYABLE_KEY", cfg.Header)
	cfg.AllowEmptyModels = env.Bool("KEYABLE_ALLOW_EMPTY_MODELS", false)
	for _, c := range p.configure {
		c(&cfg)
	}
	if cfg.Mode != ModeHeader && cfg.Mode != ModeBearer {
		return fmt.Errorf("keyable: unknown mode %q", cfg.Mode)
	}
	p.config = cfg
	app.Migrations(Migrations...)
	app.Services(p)
	return nil
}

// Config returns the configuration in use.
func (p *Package) Config() Config { return p.config }

// From returns the registered package.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

// Create makes a key named name for owner (nil = a key of no model) and returns it with the
// plain-text key, "<id>|<secret>". Only its hash is stored: show the plain key once.
func Create(ctx context.Context, owner *Subject, name string) (ApiKey, string, error) {
	secret := rand.Text() + rand.Text()
	k := ApiKey{Key: hash(secret)}
	if name != "" {
		k.Name = &name
	}
	if owner != nil {
		k.KeyableType, k.KeyableID = &owner.Table, &owner.ID
	}
	if err := model.Create(ctx, &k); err != nil {
		return k, "", err
	}
	return k, strconv.FormatInt(k.ID, 10) + "|" + secret, nil
}

// ErrInvalidKey is returned for a key that is malformed, unknown, revoked or wrong.
var ErrInvalidKey = errors.New("keyable: invalid API key")

// Find returns the live key matching a plain-text key.
func Find(ctx context.Context, plain string) (ApiKey, error) {
	idPart, secret, ok := strings.Cut(plain, "|")
	id, err := strconv.ParseInt(idPart, 10, 64)
	if !ok || err != nil || secret == "" {
		return ApiKey{}, ErrInvalidKey
	}
	k, err := Keys().WhereEq("id", id).First(ctx)
	if db.IsNotFound(err) {
		return k, ErrInvalidKey
	}
	if err != nil {
		return k, err
	}
	if subtle.ConstantTimeCompare([]byte(k.Key), []byte(hash(secret))) != 1 {
		return ApiKey{}, ErrInvalidKey
	}
	return k, nil
}

// Keys queries the live (not revoked) keys.
func Keys() *model.Builder[ApiKey] { return model.Query[ApiKey]().WhereNull("deleted_at") }

// KeysOf lists the live keys of a model, newest first.
func KeysOf(ctx context.Context, owner Subject) ([]ApiKey, error) {
	return Keys().WhereEq("keyable_type", owner.Table).WhereEq("keyable_id", owner.ID).OrderByDesc("id").Get(ctx)
}

// Revoke soft-deletes a key: it stops authenticating at once.
func Revoke(ctx context.Context, id int64) error {
	_, err := Keys().WhereEq("id", id).Update(ctx, db.Values{"deleted_at": time.Now().UTC()})
	return err
}

func hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

type ctxKey struct{}

// Current returns the key that authenticated the request, false outside Authenticate.
func Current(ctx context.Context) (ApiKey, bool) {
	k, ok := ctx.Value(ctxKey{}).(ApiKey)
	return k, ok
}

// Unauthorized is the JSON body of a rejected request.
var Unauthorized = map[string]any{"errors": []map[string]string{{"message": "Unauthorized"}}}

// Authenticate lets through requests carrying a valid key (header or bearer, per Config),
// updates its last_used_at and exposes it with Current. Others get 401 JSON.
type Authenticate struct{}

func (Authenticate) Handle(r *web.Request, next web.Next) *web.Response {
	cfg := From(r).config
	plain := r.Header.Get(cfg.Header)
	if cfg.Mode == ModeBearer {
		plain, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	k, err := Find(r, strings.TrimSpace(plain))
	if errors.Is(err, ErrInvalidKey) {
		return unauthorized()
	}
	if err != nil {
		return web.Fail(err)
	}
	if owner, ok := k.Keyable(); ok {
		exists, err := db.Table(owner.Table).WhereEq("id", owner.ID).Exists(r)
		if err != nil {
			return web.Fail(err)
		}
		if !exists {
			return unauthorized()
		}
	} else if !cfg.AllowEmptyModels {
		return unauthorized()
	}
	if err := model.Update(r, &k, db.Values{"last_used_at": time.Now().UTC()}); err != nil {
		return web.Fail(err)
	}
	return next(r.WithContext(context.WithValue(r.Context(), ctxKey{}, k)))
}

func unauthorized() *web.Response {
	return web.JSON(Unauthorized).WithStatus(http.StatusUnauthorized)
}
