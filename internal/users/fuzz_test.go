package users

import (
	"net/url"
	"testing"
)

func FuzzPagination(f *testing.F) {
	for _, seed := range []string{"", "page=2&limit=50", "page=0", "limit=101", "page=-1", "page=99999999999", "page=1&page=2", "limit=%zz", "page=+3"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		query, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		page, limit, issues := pagination(query)
		for _, issue := range issues {
			if issue.Path != "page" && issue.Path != "limit" {
				t.Fatalf("issue on %q", issue.Path)
			}
		}
		if len(issues) == 0 && (page < 1 || page > 1_000_000 || limit < 1 || limit > 100) {
			t.Fatalf("accepted page=%d limit=%d from %q", page, limit, raw)
		}
	})
}
