package httpx

import (
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

var corsMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// CORS handles origin patterns and preflight before any application rejection.
func CORS(origins []string, next http.Handler) http.Handler {
	var patterns []*regexp.Regexp
	for _, origin := range origins {
		origin = strings.TrimSuffix(Strip(origin), "/")
		if origin == "" {
			continue
		}
		// Spring's origin patterns also support an optional wildcard port.
		port := ""
		if strings.HasSuffix(origin, ":[*]") {
			origin = strings.TrimSuffix(origin, ":[*]")
			port = "(?::[0-9]+)?"
		}
		pattern := strings.ReplaceAll(regexp.QuoteMeta(origin), `\*`, ".*")
		patterns = append(patterns, regexp.MustCompile("(?i)^"+pattern+port+"$"))
	}
	if len(patterns) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		w.Header().Add("Vary", "Access-Control-Request-Method")
		w.Header().Add("Vary", "Access-Control-Request-Headers")
		origin := r.Header.Get("Origin")
		if origin == "" || sameOrigin(r, origin) {
			next.ServeHTTP(w, r)
			return
		}
		method := r.Method
		requestedMethod := r.Header.Get("Access-Control-Request-Method")
		preflight := method == http.MethodOptions && requestedMethod != ""
		if preflight {
			method = requestedMethod
		}
		allowed := slices.ContainsFunc(patterns, func(pattern *regexp.Regexp) bool {
			return pattern.MatchString(origin)
		})
		if !allowed || !slices.Contains(corsMethods, method) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "Invalid CORS request")
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Expose-Headers", "X-Request-Id, Retry-After")
		if preflight {
			w.Header().Set("Access-Control-Allow-Methods", strings.Join(corsMethods, ", "))
			if headers := r.Header.Values("Access-Control-Request-Headers"); len(headers) > 0 {
				w.Header().Set("Access-Control-Allow-Headers", strings.Join(headers, ", "))
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func sameOrigin(r *http.Request, origin string) bool {
	scheme, port := "http", ":80"
	if r.TLS != nil {
		scheme, port = "https", ":443"
	}
	return strings.EqualFold(strings.TrimSuffix(origin, port), scheme+"://"+strings.TrimSuffix(r.Host, port))
}
