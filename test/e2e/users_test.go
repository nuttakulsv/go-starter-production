package e2e

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/identity"
)

type profile struct {
	ID        string
	Email     string
	Name      string
	Role      string
	CreatedAt string
}

func readProfile(t *testing.T, r reply) profile {
	t.Helper()
	expect(t, r, 200, "")
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(r.body, &fields); err != nil || len(fields) != 5 {
		t.Fatalf("unexpected profile fields: %s (%v)", r.body, err)
	}
	for _, name := range []string{"id", "email", "name", "role", "createdAt"} {
		if fields[name] == nil {
			t.Fatalf("missing profile field %s", name)
		}
	}
	var user profile
	if err := json.Unmarshal(r.body, &user); err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(user.ID); err != nil {
		t.Fatalf("invalid user ID: %v", err)
	}
	if _, err := time.Parse(time.RFC3339Nano, user.CreatedAt); err != nil || !strings.HasSuffix(user.CreatedAt, "Z") {
		t.Fatalf("invalid UTC createdAt: %s (%v)", user.CreatedAt, err)
	}
	return user
}

func expectIssues(t *testing.T, r reply, want ...httpx.FieldIssue) {
	t.Helper()
	expect(t, r, 400, "VALIDATION_FAILED")
	var problem httpx.Problem
	if err := json.Unmarshal(r.body, &problem); err != nil || !reflect.DeepEqual(problem.Errors, want) {
		t.Fatalf("validation issues=%v, want %v (%v)", problem.Errors, want, err)
	}
}

func TestUserProfile(t *testing.T) { forPublicTargets(t, testUserProfile) }

func testUserProfile(t *testing.T) {
	email := uniqueEmail()
	pair := register(t, email, originalPassword)
	auth := bearer(pair)
	me := func() profile { return readProfile(t, request(1, "GET", "/v1/users/me", nil, auth)) }
	patch := func(body any) reply { return request(0, "PATCH", "/v1/users/me", body, auth) }
	original := me()
	if original.Email != email || original.Name != "Somchai" || original.Role != "user" {
		t.Fatalf("unexpected original profile: %+v", original)
	}
	updated := readProfile(t, patch(map[string]string{
		"name": "  สมชาย ใจดี  ", "role": "admin", "email": "victim@example.com", "id": uuid.NewString(),
	}))
	want := original
	want.Name = "สมชาย ใจดี"
	if updated != want || me() != want {
		t.Fatalf("name-only update: got %+v, want %+v", updated, want)
	}
	for _, tc := range []struct {
		body    any
		message string
	}{
		{map[string]string{"name": "   "}, "must not be blank"},
		{map[string]string{}, "must not be blank"},
		{map[string]any{"name": nil}, "must not be blank"},
		{map[string]string{"NAME": "wrong case"}, "must not be blank"},
		{map[string]string{"name": "a\u0085b"}, "must not contain control characters"},
		{map[string]string{"name": strings.Repeat("😀", 51)}, "size must be between 0 and 100"},
	} {
		expectIssues(t, patch(tc.body), httpx.FieldIssue{Path: "name", Message: tc.message})
	}
	if me() != want {
		t.Fatal("invalid updates modified the profile")
	}
	maxName := strings.Repeat("😀", 50)
	if updated := readProfile(t, patch(map[string]string{"name": "\u2003" + maxName + "\t"})); updated.Name != maxName {
		t.Fatalf("100 UTF-16 units were not accepted: %+v", updated)
	}
	expect(t, request(0, "GET", "/v1/users", nil, auth), 403, "AUTH_FORBIDDEN")
	expect(t, request(0, "GET", "/v1/users/me", nil, ""), 401, "AUTH_TOKEN_MISSING")
	expect(t, patch(map[string]int{"name": 1}), 400, "BAD_REQUEST")
}

func TestDeletedUserAccessToken(t *testing.T) { forPublicTargets(t, testDeletedUserAccessToken) }

func testDeletedUserAccessToken(t *testing.T) {
	ctx := localDB(t)
	email := uniqueEmail()
	pair := register(t, email, originalPassword)
	readProfile(t, request(0, "GET", "/v1/users/me", nil, bearer(pair)))
	tag, err := testPool.Exec(ctx, "DELETE FROM users WHERE email=$1", email)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("delete user: %v", err)
	}
	for _, r := range []reply{
		request(0, "GET", "/v1/users/me", nil, bearer(pair)),
		request(1, "PATCH", "/v1/users/me", map[string]string{"name": "Deleted"}, bearer(pair)),
	} {
		expect(t, r, 401, "AUTH_TOKEN_INVALID")
		if r.header.Get("WWW-Authenticate") != "Bearer" {
			t.Fatal("deleted user response omitted bearer challenge")
		}
	}
}

func seededAdmin(t *testing.T) identity.TokenPair {
	t.Helper()
	if testPool == nil {
		t.Skip("requires the locally seeded administrator")
	}
	return login(t, "seed-admin@example.com", originalPassword)
}

func TestUserPagination(t *testing.T) { forPublicTargets(t, testUserPagination) }

func testUserPagination(t *testing.T) {
	ctx := localDB(t)
	admin := seededAdmin(t)
	ids := make([]string, 0, 3)
	tiedTime := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	for range 3 {
		pair := register(t, uniqueEmail(), originalPassword)
		u := readProfile(t, request(0, "GET", "/v1/users/me", nil, bearer(pair)))
		ids = append(ids, u.ID)
		// Equal timestamps exercise the UUID tie-breaker across page boundaries.
		if _, err := testPool.Exec(ctx, "UPDATE users SET created_at=$2 WHERE id=$1",
			u.ID, tiedTime); err != nil {
			t.Fatal(err)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	var total int
	if err := testPool.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&total); err != nil {
		t.Fatal(err)
	}
	list := func(query string, page, limit int) []profile {
		t.Helper()
		r := request(0, "GET", "/v1/users"+query, nil, bearer(admin))
		expect(t, r, 200, "")
		var result struct {
			Data []json.RawMessage
			Meta struct{ Page, Limit, Total, TotalPages int }
		}
		if err := json.Unmarshal(r.body, &result); err != nil {
			t.Fatal(err)
		}
		if result.Data == nil || result.Meta.Page != page || result.Meta.Limit != limit ||
			result.Meta.Total != total || result.Meta.TotalPages != (total+limit-1)/limit {
			t.Fatalf("invalid page: %s", r.body)
		}
		users := make([]profile, 0, len(result.Data))
		for _, raw := range result.Data {
			users = append(users, readProfile(t, reply{status: 200, body: raw}))
		}
		return users
	}
	first := list("?page=1&limit=2", 1, 2)
	second := list("?page=2&limit=2", 2, 2)
	if len(first) != 2 || len(second) != 2 || first[0].ID != ids[0] || first[1].ID != ids[1] || second[0].ID != ids[2] {
		t.Fatalf("page ordering: first=%+v second=%+v expected first IDs=%v", first, second, ids)
	}
	if first[0].CreatedAt != tiedTime.Format(time.RFC3339Nano) {
		t.Fatalf("fractional timestamp lost: %s", first[0].CreatedAt)
	}
	if defaults := list("", 1, 20); len(defaults) != min(total, 20) {
		t.Fatalf("default page length=%d", len(defaults))
	}
	if beyond := list("?page=1000000&limit=100", 1000000, 100); len(beyond) != 0 {
		t.Fatalf("out-of-range page returned %d users", len(beyond))
	}
	for _, tc := range []struct {
		query, field, message string
	}{
		{"?page=abc", "page", "has an invalid value"},
		{"?limit=1.5", "limit", "has an invalid value"},
		{"?page=0", "page", "must be greater than or equal to 1"},
		{"?page=1000001", "page", "must be less than or equal to 1000000"},
		{"?limit=0", "limit", "must be greater than or equal to 1"},
		{"?limit=500", "limit", "must be less than or equal to 100"},
	} {
		expectIssues(t, request(0, "GET", "/v1/users"+tc.query, nil, bearer(admin)),
			httpx.FieldIssue{Path: tc.field, Message: tc.message})
	}
}
