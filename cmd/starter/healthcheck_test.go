package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHealthcheckInvalidPort(t *testing.T) {
	t.Setenv("MANAGEMENT_PORT", "65536")
	if err := healthcheck(); err == nil {
		t.Fatal("invalid management port accepted")
	}
}

func TestHealthcheckReadiness(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/actuator/health/readiness" {
			t.Error("unexpected health probe")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if status.Load() == http.StatusFound {
			w.Header().Set("Location", "/actuator/health/readiness")
		}
		w.WriteHeader(int(status.Load()))
	}))
	defer server.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("MANAGEMENT_PORT", port)
	if err := healthcheck(); err != nil {
		t.Fatal(err)
	}
	status.Store(http.StatusServiceUnavailable)
	if err := healthcheck(); err == nil {
		t.Fatal("unready application reported healthy")
	}
	status.Store(http.StatusFound)
	if err := healthcheck(); err == nil {
		t.Fatal("redirect reported healthy")
	}
}
