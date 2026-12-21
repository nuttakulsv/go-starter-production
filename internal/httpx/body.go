package httpx

import (
	"fmt"
	"net/http"
)

// BodyLimit caps declared and streamed bodies before the handler can decode them.
func BodyLimit(limit int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > limit {
			WriteProblem(w, r, http.StatusRequestEntityTooLarge, "", fmt.Sprintf("Request body is larger than %d bytes", limit))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}
