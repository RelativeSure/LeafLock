package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const apiTestPassword = "Api-Test-Passw0rd!" // secretlint-disable-line

func (f apiFixture) apiKey(t *testing.T, u apiUser, access string) (id, key string) {
	t.Helper()
	var out struct{ ID, Key string }
	body := fmt.Sprintf(`{"name":"test","access":%q,"expires_in_days":30,"password":%q}`, access, apiTestPassword)
	require.Equal(t, 201, f.do(t, "POST", "/api-keys", u.token, body, &out))
	require.Regexp(t, `^llk_[A-Za-z0-9_-]{43}$`, out.Key)
	return out.ID, out.Key
}

// apiKeyRoutes are the only routes that accept an API key. Before adding one,
// think of what a leaked key could do with it.
var apiKeyRoutes = strings.Fields(`
	GET/notes POST/notes GET/notes/trash GET/notes/{} PUT/notes/{} DELETE/notes/{}
	POST/notes/{}/restore POST/notes/{}/pin POST/notes/{}/folder
	POST/notes/{}/tags DELETE/notes/{}/tags/{}
	GET/notes/{}/versions GET/notes/{}/versions/{} POST/notes/{}/versions/{}
	POST/notes/bulk/delete POST/notes/bulk/restore POST/notes/bulk/folder POST/notes/bulk/tags
	GET/tags POST/tags DELETE/tags/{}
	GET/folders POST/folders DELETE/folders/{}
	GET/templates POST/templates GET/templates/{} PUT/templates/{} DELETE/templates/{} POST/templates/{}/use
	GET/settings PUT/settings GET/profile`)

func newKeyRequest(method, path, key string) *http.Request {
	req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	return req
}

func TestAPIKeyRoutes(t *testing.T) {
	f := newAPIFixture(t)
	u := f.user(t)
	_, readKey := f.apiKey(t, u, "read")
	_, writeKey := f.apiKey(t, u, "write")
	accepts := map[string]bool{}
	for _, route := range apiKeyRoutes {
		accepts[route] = true
	}

	data, err := openAPIFS.ReadFile("docs/openapi.json")
	require.NoError(t, err)
	var spec struct {
		Paths map[string]map[string]struct {
			Security []any `json:"security"`
		} `json:"paths"`
	}
	require.NoError(t, json.Unmarshal(data, &spec))
	param := regexp.MustCompile(`\{\w+\}`)
	seen := 0
	for path, methods := range spec.Paths {
		for method, op := range methods {
			if len(op.Security) == 0 {
				continue
			}
			method = strings.ToUpper(method)
			route := method + param.ReplaceAllString(path, "{}")
			// An ID that doesn't exist, so that nothing is changed
			url := param.ReplaceAllString(path, uuid.NewString())
			var out struct{ Code string }
			call := func(key string) string {
				out.Code = ""
				f.mr.FlushAll() // the failed-request limit
				resp, err := f.app.Test(newKeyRequest(method, url, key), -1)
				require.NoError(t, err)
				defer func() { _ = resp.Body.Close() }()
				_ = json.NewDecoder(resp.Body).Decode(&out)
				require.NotEqual(t, 401, resp.StatusCode, route)
				return out.Code
			}
			if !accepts[route] {
				require.Equal(t, "API_KEY_NOT_ALLOWED", call(writeKey), route)
				continue
			}
			seen++
			require.NotContains(t, call(writeKey), "API_KEY", route)
			if method == "GET" {
				require.NotContains(t, call(readKey), "API_KEY", route)
			} else {
				require.Equal(t, "API_KEY_READ_ONLY", call(readKey), route)
			}
		}
	}
	require.Equal(t, len(apiKeyRoutes), seen, "every listed route is in the spec")
}

func TestAPIKeyLifecycleAPI(t *testing.T) {
	f := newAPIFixture(t)
	u, other := f.user(t), f.user(t)
	ctx := context.Background()
	id, key := f.apiKey(t, u, "write")

	require.Equal(t, 200, f.do(t, "POST", "/folders", key, `{"name":"From a script"}`, nil))
	var folders struct {
		Folders []struct{ Name string }
	}
	require.Equal(t, 200, f.do(t, "GET", "/folders", u.token, "", &folders))
	require.Len(t, folders.Folders, 1, "the key works for its owner")
	require.Equal(t, 200, f.do(t, "GET", "/folders", other.token, "", &folders))
	require.Empty(t, folders.Folders)

	var list struct {
		APIKeys []map[string]any `json:"api_keys"`
	}
	require.Equal(t, 200, f.do(t, "GET", "/api-keys", u.token, "", &list))
	require.Len(t, list.APIKeys, 1)
	require.NotNil(t, list.APIKeys[0]["last_used_at"])
	raw, _ := json.Marshal(list)
	require.NotContains(t, string(raw), key)
	var stored int
	require.NoError(t, f.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM api_keys k WHERE position($1 IN k::text) > 0`, key).Scan(&stored))
	require.Zero(t, stored, "the key itself isn't stored")

	require.Equal(t, 404, f.do(t, "DELETE", "/api-keys/"+id, other.token, "", nil), "another user's key")
	require.Equal(t, 404, f.do(t, "DELETE", "/api-keys/not-a-uuid", u.token, "", nil))
	require.Equal(t, 200, f.do(t, "GET", "/tags", key, "", nil))
	require.Equal(t, 200, f.do(t, "DELETE", "/api-keys/"+id, u.token, "", nil))
	require.Equal(t, 401, f.do(t, "GET", "/tags", key, "", nil), "revoked")

	id, key = f.apiKey(t, u, "read")
	_, err := f.pool.Exec(ctx, `UPDATE api_keys SET expires_at = NOW() - INTERVAL '1 second' WHERE id = $1`, id)
	require.NoError(t, err)
	require.Equal(t, 401, f.do(t, "GET", "/tags", key, "", nil), "expired")

	// What a password reset does to users.session_epoch
	_, key = f.apiKey(t, u, "read")
	_, err = f.pool.Exec(ctx, `UPDATE users SET session_epoch = session_epoch + 1 WHERE id = $1`, u.id)
	require.NoError(t, err)
	require.Equal(t, 401, f.do(t, "GET", "/tags", key, "", nil), "after a password reset")
	require.Equal(t, 401, f.do(t, "GET", "/tags", "llk_unknown", "", nil))

	var audited int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_log
		WHERE user_id = $1 AND action IN ('create_api_key', 'revoke_api_key')`, u.id).Scan(&audited))
	require.Equal(t, 4, audited)
}

func TestCreateAPIKeyValidationAPI(t *testing.T) {
	f := newAPIFixture(t)
	u := f.user(t)
	create := func(name, access string, days int, password string) int {
		body, _ := json.Marshal(map[string]any{"name": name, "access": access, "expires_in_days": days, "password": password})
		return f.do(t, "POST", "/api-keys", u.token, string(body), nil)
	}
	require.Equal(t, 403, create("a", "read", 30, "wrong"), "a 401 would sign the web app out")
	require.Equal(t, 400, create("  ", "read", 30, apiTestPassword))
	require.Equal(t, 400, create(strings.Repeat("ø", 101), "read", 30, apiTestPassword))
	require.Equal(t, 400, create("a", "admin", 30, apiTestPassword))
	require.Equal(t, 400, create("a", "read", 0, apiTestPassword), "no key without an end date")
	require.Equal(t, 201, create(strings.Repeat("ø", 100), "read", 365, apiTestPassword))

	_, err := f.pool.Exec(context.Background(), `
		INSERT INTO api_keys (user_id, name, key_hash, access, session_epoch, expires_at)
		SELECT id, 'x', sha256((id::text || i)::bytea), 'read', 1, NOW()
		FROM users, generate_series(1, 18) i WHERE id = $1`, u.id)
	require.NoError(t, err)

	// 19 keys now: of requests sent together, only one may get the last place
	codes := make(chan int, 6)
	for range cap(codes) {
		go func() { codes <- create("together", "read", 30, apiTestPassword) }()
	}
	created := 0
	for range cap(codes) {
		if code := <-codes; code == 201 {
			created++
		} else {
			require.Equal(t, 409, code)
		}
	}
	require.Equal(t, 1, created)
	require.Equal(t, 409, create("one too many", "read", 30, apiTestPassword))
}
