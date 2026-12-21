package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBodyLimitBoundaries(t *testing.T) {
	const limit = 64
	const body = `{"name":"ok"}`
	handler := BodyLimit(limit, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var dst struct {
			Name string `json:"name"`
		}
		if DecodeJSON(w, r, &dst) {
			if dst.Name != "ok" {
				t.Fatal("body was not decoded")
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	for _, streamed := range []bool{false, true} {
		for _, size := range []int{limit - 1, limit, limit + 1} {
			t.Run(fmt.Sprintf("streamed=%t/size=%d", streamed, size), func(t *testing.T) {
				r := httptest.NewRequest("POST", "/", strings.NewReader(body+strings.Repeat(" ", size-len(body))))
				if streamed {
					r.ContentLength = -1
					r.TransferEncoding = []string{"chunked"}
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if size > limit {
					readProblem(t, w, 413, "CONTENT_TOO_LARGE")
				} else if w.Code != 204 {
					t.Fatalf("body length %d rejected: %d %s", size, w.Code, w.Body)
				}
			})
		}
	}
}
