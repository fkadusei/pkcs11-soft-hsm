package main

import (
	"example.com/soft-hsm/internal/auditretention"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMonitoringRejectsStaleObservationsDuringBlockedCollection(t *testing.T) {
	h := auditretention.Health{Version: 1, Ready: true, LastSuccess: time.Now().Add(-time.Minute), StaleSeconds: 30, MaxLagRecords: 128}
	handler := monitoring(func() auditretention.Health { return h })
	for _, path := range []string{"/readyz", "/status", "/metrics", "/healthz"} {
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, httptest.NewRequest("GET", path, nil))
		switch path {
		case "/readyz":
			if out.Code != 503 || !strings.Contains(out.Body.String(), "stale_evidence") {
				t.Fatal("stale ready", out.Code)
			}
		case "/status":
			if !strings.Contains(out.Body.String(), `"ready":false`) {
				t.Fatal("stale status healthy")
			}
		case "/metrics":
			if !strings.Contains(out.Body.String(), "hsm_retention_ready 0\n") {
				t.Fatal("stale metric healthy")
			}
		case "/healthz":
			if out.Code != 200 {
				t.Fatal("liveness conflated with readiness")
			}
		}
	}
	h.LastSuccess = time.Now()
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, httptest.NewRequest("GET", "/readyz", nil))
	if out.Code != 200 {
		t.Fatal("fresh healthy observation denied")
	}
}
