package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nuttakulsv/go-starter-production/internal/token"
)

func TestOpenAPIRoutes(t *testing.T) {
	var doc struct {
		Paths      map[string]map[string]json.RawMessage
		Components struct {
			Schemas, SecuritySchemes map[string]json.RawMessage
		}
	}
	if err := json.Unmarshal(openAPI, &doc); err != nil {
		t.Fatal(err)
	}
	documented := make(map[string]bool)
	for path, operations := range doc.Paths {
		for method := range operations {
			documented[strings.ToUpper(method)+" "+path] = true
		}
	}
	for _, cfg := range []Config{
		{Target: TargetAll, SwaggerEnabled: true}, {Target: TargetAll},
		{Target: TargetAPI, SwaggerEnabled: true}, {Target: TargetAPI},
	} {
		docs := cfg.SwaggerEnabled
		mux := http.NewServeMux()
		registered := make(map[string]bool)
		registerPublicRoutes(func(pattern string, handler http.Handler) {
			mux.Handle(pattern, handler)
			registered[pattern] = true
		}, cfg, &health{}, nil, &token.Verifier{})
		for pattern := range registered {
			if !documented[pattern] {
				t.Errorf("registered route %s is absent from OpenAPI", pattern)
			}
		}
		for pattern := range documented {
			if !docs && (pattern == "GET /docs" || pattern == "GET /docs/json") {
				if registered[pattern] {
					t.Errorf("disabled docs route %s was registered", pattern)
				}
				continue
			}
			method, path, _ := strings.Cut(pattern, " ")
			_, matched := mux.Handler(httptest.NewRequest(method, path, nil))
			if !registered[pattern] || matched != pattern {
				t.Errorf("documented route %s is absent from the mux", pattern)
			}
		}
	}
	for _, name := range []string{"RegisterRequest", "LoginRequest", "RefreshRequest", "ChangePasswordRequest",
		"UpdateProfileRequest", "TokenPair", "User", "UserPage", "Problem"} {
		if doc.Components.Schemas[name] == nil {
			t.Errorf("missing schema %s", name)
		}
	}
	var scheme struct{ Type, Scheme, BearerFormat string }
	if err := json.Unmarshal(doc.Components.SecuritySchemes["bearer"], &scheme); err != nil ||
		scheme.Type != "http" || scheme.Scheme != "bearer" || scheme.BearerFormat != "JWT" {
		t.Fatalf("invalid bearer security scheme: %+v (%v)", scheme, err)
	}
}
