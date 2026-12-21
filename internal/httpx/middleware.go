package httpx

import (
	"errors"
	"log/slog"
	"net/http"
)

// SecurityHeaders sets headers on every response passing through the middleware.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

// Recover converts an unexpected panic before response commitment into a problem.
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writer := &committedWriter{ResponseWriter: w}
		defer func() {
			if recovered := recover(); recovered != nil {
				if err, ok := recovered.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(http.ErrAbortHandler)
				}
				// Panic values can contain credentials or request payloads.
				slog.Error("Unhandled request panic", "requestId", RequestID(r.Context()))
				if writer.committed {
					panic(http.ErrAbortHandler)
				}
				WriteProblem(w, r, http.StatusInternalServerError, "", "Something went wrong on our side.")
			}
		}()
		next.ServeHTTP(writer, r)
	})
}

type committedWriter struct {
	http.ResponseWriter
	committed bool
}

func (w *committedWriter) WriteHeader(status int) {
	w.committed = w.committed || status >= 200 || status == http.StatusSwitchingProtocols
	w.ResponseWriter.WriteHeader(status)
}

func (w *committedWriter) Write(p []byte) (int, error) {
	w.committed = true
	return w.ResponseWriter.Write(p)
}

// Unwrap gives http.ResponseController access to the underlying writer.
func (w *committedWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
