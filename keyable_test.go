package keyable_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	"github.com/jeffersongoncalves/laravel-go-keyable"
)

type User struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func (User) TableName() string { return "users" }

var usersTable = db.Migration{Name: "2026_01_01_000000_create_users_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "users", func(t *schema.Blueprint) { t.ID(); t.String("name") })
}}

func newApp(t *testing.T, env map[string]string) *laraveltest.Client {
	t.Helper()
	env["DATABASE_URL"] = "sqlite::memory:"
	return laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Packages:   []laravel.Package{keyable.New()},
		Migrations: []db.Migration{usersTable},
		Routes: laravel.Routes{API: func(route *routing.Router, _ *config.Config) {
			route.Get("/me", func(r *web.Request) *web.Response {
				k, _ := keyable.Current(r)
				return web.Text(*k.Name)
			}).Middleware(keyable.Authenticate{})
		}},
	}, laraveltest.Env(env), laraveltest.RefreshDatabase)
}

func call(client *laraveltest.Client, header, value string) int {
	req := httptest.NewRequest("GET", "https://example.com/api/me", nil)
	if header != "" {
		req.Header.Set(header, value)
	}
	return client.Do(req).Status
}

func TestCreateFindAndRevoke(t *testing.T) {
	client := newApp(t, map[string]string{})
	ctx := client.Context()
	user := User{Name: "Ana"}
	if err := model.Create(ctx, &user); err != nil {
		t.Fatal(err)
	}
	owner := keyable.Of("users", user.ID)
	k, plain, err := keyable.Create(ctx, &owner, "ci")
	if err != nil {
		t.Fatal(err)
	}
	if k.Key == plain || len(k.Key) != 64 {
		t.Fatalf("stored key is not a hash: %q", k.Key)
	}
	found, err := keyable.Find(ctx, plain)
	if err != nil || found.ID != k.ID {
		t.Fatalf("find = %+v, %v", found, err)
	}
	if s, ok := found.Keyable(); !ok || s != owner {
		t.Fatalf("keyable = %+v", s)
	}
	for _, bad := range []string{"", "x", "1|", "abc|def", plain + "x"} {
		if _, err := keyable.Find(ctx, bad); !errors.Is(err, keyable.ErrInvalidKey) {
			t.Fatalf("find(%q) = %v", bad, err)
		}
	}
	if list, _ := keyable.KeysOf(ctx, owner); len(list) != 1 {
		t.Fatalf("keys = %d", len(list))
	}
	if err := keyable.Revoke(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := keyable.Find(ctx, plain); !errors.Is(err, keyable.ErrInvalidKey) {
		t.Fatalf("revoked key still found: %v", err)
	}
}

func TestMiddlewareHeaderMode(t *testing.T) {
	client := newApp(t, map[string]string{})
	ctx := client.Context()
	user := User{Name: "Ana"}
	_ = model.Create(ctx, &user)
	owner := keyable.Of("users", user.ID)
	k, plain, _ := keyable.Create(ctx, &owner, "ci")

	if s := call(client, "", ""); s != 401 {
		t.Fatalf("no key = %d", s)
	}
	if s := call(client, "X-Authorization", plain+"x"); s != 401 {
		t.Fatalf("wrong key = %d", s)
	}
	if s := call(client, "X-Authorization", plain); s != 200 {
		t.Fatalf("valid key = %d", s)
	}
	used, _ := model.Query[keyable.ApiKey]().WhereEq("id", k.ID).First(ctx)
	if used.LastUsedAt == nil {
		t.Fatal("last_used_at not set")
	}

	// Without a model, and when its model is gone, the key is refused.
	_, orphan, _ := keyable.Create(ctx, nil, "orphan")
	if s := call(client, "X-Authorization", orphan); s != 401 {
		t.Fatalf("key without model = %d", s)
	}
	_, _ = model.Query[User]().WhereEq("id", user.ID).Delete(ctx)
	if s := call(client, "X-Authorization", plain); s != 401 {
		t.Fatalf("key of deleted model = %d", s)
	}
}

func TestMiddlewareBearerModeAllowsEmptyModels(t *testing.T) {
	client := newApp(t, map[string]string{"KEYABLE_MODE": "bearer", "KEYABLE_ALLOW_EMPTY_MODELS": "true"})
	_, plain, _ := keyable.Create(client.Context(), nil, "service")
	if s := call(client, "X-Authorization", plain); s != 401 {
		t.Fatalf("header in bearer mode = %d", s)
	}
	if s := call(client, "Authorization", "Bearer "+plain); s != 200 {
		t.Fatalf("bearer = %d", s)
	}
}
