package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAdmissionCapacityAndRecovery(t *testing.T) {
	const max = 64
	entered := make(chan struct{}, max)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/held", func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-r.Context().Done()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := RequestIDs(Recover(Admission(max, SecurityHeaders(mux))))

	// Filling the entire gate twice proves every canceled handler released its permit.
	for round := 0; round < 2; round++ {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		replies := make(chan int, max)
		for range max {
			go func() {
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", "/v1/held", nil))
				replies <- w.Code
			}()
		}
		deadline := time.After(5 * time.Second)
		for range max {
			select {
			case <-entered:
			case <-deadline:
				t.Fatalf("round %d: could not fill the gate", round)
			}
		}
		w := httptest.NewRecorder()
		extra, cancelExtra := context.WithTimeout(context.Background(), time.Second)
		handler.ServeHTTP(w, httptest.NewRequestWithContext(extra, "GET", "/v1/held", nil))
		cancelExtra()
		readProblem(t, w, 503, "SERVICE_UNAVAILABLE")
		if w.Header().Get("Retry-After") != "1" || w.Header().Get("X-Content-Type-Options") != "" {
			t.Fatalf("capacity headers: %v", w.Header())
		}
		for _, path := range []string{"/health/live", "/.well-known/jwks.json"} {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != 200 {
				t.Fatalf("%s status=%d at capacity", path, w.Code)
			}
		}
		cancel()
		deadline = time.After(5 * time.Second)
		for range max {
			select {
			case status := <-replies:
				if status != 204 {
					t.Fatalf("admitted request status=%d", status)
				}
			case <-deadline:
				t.Fatal("canceled request did not return")
			}
		}
	}
}

func TestAdmissionReturnsPermitAfterPanic(t *testing.T) {
	handler := RequestIDs(Recover(Admission(1, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/panic" {
			panic("test panic")
		}
		w.WriteHeader(http.StatusNoContent)
	}))))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/v1/panic", nil))
	readProblem(t, w, 500, "INTERNAL_SERVER_ERROR")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/v1/ok", nil))
	if w.Code != 204 {
		t.Fatalf("permit lost after panic: %d", w.Code)
	}
}
