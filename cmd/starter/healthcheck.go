package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"
)

func healthcheck() error {
	port := os.Getenv("MANAGEMENT_PORT")
	if port == "" {
		port = "8081"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("invalid MANAGEMENT_PORT")
	}
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(n))+"/actuator/health/readiness", nil)
	if err != nil {
		return errors.New("readiness probe failed")
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("readiness probe failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("readiness probe failed")
	}
	return nil
}
