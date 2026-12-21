package users

import (
	"net/url"
	"reflect"
	"testing"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
)

func TestPagination(t *testing.T) {
	for _, tc := range []struct {
		query       string
		page, limit int
		issues      httpx.Validation
	}{
		{"", 1, 20, nil},
		{"page=1000000&limit=100", 1000000, 100, nil},
		{"page=1&limit=1", 1, 1, nil},
		{"page=0&limit=101", 0, 101, httpx.Validation{
			{Path: "page", Message: "must be greater than or equal to 1"},
			{Path: "limit", Message: "must be less than or equal to 100"},
		}},
		{"page=1000001&limit=-1", 1000001, -1, httpx.Validation{
			{Path: "page", Message: "must be less than or equal to 1000000"},
			{Path: "limit", Message: "must be greater than or equal to 1"},
		}},
		{"page=abc&limit=1.5", 1, 20, httpx.Validation{
			{Path: "page", Message: "has an invalid value"},
			{Path: "limit", Message: "has an invalid value"},
		}},
		{"page=2147483648", 1, 20, httpx.Validation{{Path: "page", Message: "has an invalid value"}}},
		{"limit=", 1, 20, httpx.Validation{{Path: "limit", Message: "has an invalid value"}}},
	} {
		t.Run(tc.query, func(t *testing.T) {
			query, err := url.ParseQuery(tc.query)
			if err != nil {
				t.Fatal(err)
			}
			page, limit, issues := pagination(query)
			if page != tc.page || limit != tc.limit || !reflect.DeepEqual(issues, tc.issues) {
				t.Fatalf("page=%d limit=%d issues=%v", page, limit, issues)
			}
		})
	}
}
