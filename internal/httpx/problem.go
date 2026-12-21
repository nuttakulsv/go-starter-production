// Package httpx provides common HTTP request and response handling.
package httpx

import (
	"encoding/json"
	"net/http"
	"strings"
)

// FieldIssue identifies a failed validation constraint.
type FieldIssue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// Problem is the RFC 9457 representation shared by application failures.
type Problem struct {
	Type      string       `json:"type"`
	Title     string       `json:"title"`
	Status    int          `json:"status"`
	Detail    string       `json:"detail,omitempty"`
	Instance  string       `json:"instance"`
	ErrorCode string       `json:"errorCode"`
	RequestID string       `json:"requestId"`
	Errors    []FieldIssue `json:"errors,omitempty"`
}

// WriteProblem sends a problem document. An empty code uses the status's default code.
func WriteProblem(w http.ResponseWriter, r *http.Request, status int, code, detail string, issues ...FieldIssue) {
	title := http.StatusText(status)
	if status == http.StatusRequestEntityTooLarge {
		title = "Content Too Large"
	}
	if title == "" {
		title = "Error"
	}
	if code == "" {
		code = strings.ReplaceAll(strings.ToUpper(title), " ", "_")
	}
	id := RequestID(r.Context())
	if id == "" {
		id = requestID(r)
		w.Header().Set("X-Request-Id", id)
	}
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{
		Type: "about:blank", Title: title, Status: status, Detail: detail,
		Instance: r.URL.EscapedPath(), ErrorCode: code, RequestID: id, Errors: issues,
	})
}

// ProblemMux preserves ServeMux's routing and Allow headers while translating
// its generated 404 and 405 responses.
func ProblemMux(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler, pattern := mux.Handler(r)
		if pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		handler.ServeHTTP(&routingWriter{ResponseWriter: w, request: r}, r)
	})
}

type routingWriter struct {
	http.ResponseWriter
	request *http.Request
	mapped  bool
}

func (w *routingWriter) WriteHeader(status int) {
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		w.mapped = true
		WriteProblem(w.ResponseWriter, w.request, status, "", "")
		return
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *routingWriter) Write(p []byte) (int, error) {
	if w.mapped {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}
