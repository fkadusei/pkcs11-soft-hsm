package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"example.com/soft-hsm/internal/auditlog"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type scannerCapture struct {
	body     bytes.Buffer
	maximum  int
	overflow bool
	headers  http.Header
	status   int
}

func (w *scannerCapture) Header() http.Header {
	if w.headers == nil {
		w.headers = make(http.Header)
	}
	return w.headers
}
func (w *scannerCapture) WriteHeader(n int) { w.status = n }
func (w *scannerCapture) Write(b []byte) (int, error) {
	if w.body.Len()+len(b) > w.maximum {
		w.overflow = true
		return 0, errors.New("scanner response budget exceeded")
	}
	return w.body.Write(b)
}

type scannerWindow struct {
	start time.Time
	count int
}
type ScannerRuntime struct {
	connectionSlots   chan struct{}
	server            *Server
	config            ScannerConfig
	http              *http.Server
	mu                sync.Mutex
	windows           map[string]scannerWindow
	concurrent        chan struct{}
	tlsRejected       atomic.Uint64
	transportRejected atomic.Uint64
	// Test seam for an actual public metadata worker; production always uses probeLimited.
	probe func(http.ResponseWriter, *http.Request, Principal)
}
type scannerTLSLog struct{ runtime *ScannerRuntime }

func (w scannerTLSLog) Write(b []byte) (int, error) { w.runtime.tlsRejected.Add(1); return len(b), nil }
func NewScannerRuntime(s *Server, c ScannerConfig) (*ScannerRuntime, error) {
	c, e := c.normalized()
	if e != nil {
		return nil, e
	}
	if s.Gateway == nil || s.Gateway.Partition != nil || s.Store.keyPolicy {
		return nil, errors.New("scanner profile requires unpartitioned storage")
	}
	if s.Store.AuditProfile() != auditlog.Profile {
		return nil, errors.New("scanner profile requires witnessed audit")
	}
	tlsConfig, e := c.TLS()
	if e != nil {
		return nil, e
	}
	runtime := &ScannerRuntime{server: s, config: c, windows: map[string]scannerWindow{}, concurrent: make(chan struct{}, c.MaxConcurrent)}
	runtime.connectionSlots = make(chan struct{}, c.MaxConcurrent*4)
	runtime.http = &http.Server{Handler: runtime, TLSConfig: tlsConfig, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 55 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(scannerTLSLog{runtime}, "", 0), TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	runtime.http.SetKeepAlivesEnabled(false)
	s.Scanner = runtime
	return runtime, nil
}
func (s *ScannerRuntime) allow(id string, maximum int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	v := s.windows[id]
	if now.Sub(v.start) >= time.Minute {
		v = scannerWindow{start: now}
	}
	if v.count >= maximum {
		return false
	}
	v.count++
	s.windows[id] = v
	return true
}
func (s *ScannerRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Connection", "close")
	actor := "scanner:unidentified"
	var meta ScannerMetadata
	var authErr error
	fingerprint := ""
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
		leaf := r.TLS.PeerCertificates[0]
		now := time.Now()
		if !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter) {
			fingerprint = certificateDigest(leaf)
		}
	}
	secret := ""
	headers := r.Header.Values("Authorization")
	if len(headers) == 1 && strings.HasPrefix(headers[0], "Bearer ") {
		secret = strings.TrimPrefix(headers[0], "Bearer ")
	}
	if fingerprint != "" && auditlog.ValidDigest(secret) {
		meta, actor, authErr = s.server.Store.authenticateScanner(secret, fingerprint)
	} else {
		authErr = errors.New("scanner authentication required")
	}
	function, scope := "scanner:denied-route", ""
	switch r.URL.Path {
	case "/api/v1/probe":
		function, scope = "scanner:probe", scannerProbeScope
	case "/api/v1/status":
		function, scope = "scanner:status", scannerStatusScope
	case "/api/v1/audit/integrity":
		function, scope = "scanner:integrity", scannerIntegrityScope
	}
	id, e := s.server.Store.Intent(actor, function, "", 0)
	if e != nil {
		bad(w, 503, "scanner audit unavailable")
		return
	}
	status, reason := 200, ""
	captured := &scannerCapture{maximum: 16 << 20, status: 200}
	switch {
	case authErr != nil:
		status, reason = 401, "scanner authentication denied"
	case !s.allow(meta.ID, s.config.RequestsPerMinute):
		status, reason = 429, "scanner identity rate exceeded"
	case r.Method != "GET" || scope == "" || r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.IsAbs():
		status, reason = 403, "scanner route denied"
	case r.ContentLength != 0 || len(r.TransferEncoding) > 0 || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "":
		status, reason = 400, "scanner accepts bodyless machine reads only"
	default:
		allowed := false
		for _, value := range meta.Scopes {
			if value == scope {
				allowed = true
			}
		}
		if !allowed {
			status, reason = 403, "scanner scope denied"
		} else {
			select {
			case s.concurrent <- struct{}{}:
				ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
				defer cancel()
				request := r.WithContext(ctx)
				switch scope {
				case scannerProbeScope:
					p := Principal{Name: actor, Role: "auditor"}
					if s.probe != nil {
						s.probe(captured, request, p)
					} else {
						s.server.probeLimited(captured, request, p, true)
					}
				case scannerStatusScope:
					respond(captured, 200, map[string]any{"engine": EngineVersion, "audit_profile": s.server.Store.AuditProfile(), "crypto_profile": "legacy", "fips_validation": "unvalidated", "gateway_ready": s.server.Gateway.Ready() && policyReady()})
				case scannerIntegrityScope:
					respond(captured, 200, s.server.Store.AuditIntegrity())
				}
				<-s.concurrent
				status = captured.status
				if captured.overflow || ctx.Err() != nil {
					status, reason = 503, "scanner response or duration budget exceeded"
				}
			default:
				status, reason = 429, "scanner concurrency exceeded"
			}
		}
	}
	if authErr == nil && (!s.server.Store.currentScanner(meta, secret, fingerprint) || !time.Now().Before(r.TLS.PeerCertificates[0].NotAfter)) {
		status, reason = 401, "scanner authority changed during read"
	}
	if status >= 400 {
		captured.body.Reset()
		bad(captured, status, "scanner request rejected")
	}
	auditStatus := "completed"
	if status >= 400 {
		auditStatus = "denied"
	}
	if e = s.server.Store.Complete(id, auditStatus, uint64(status), reason); e != nil {
		bad(w, 503, "scanner audit completion unavailable")
		return
	}
	if authErr == nil && (!s.server.Store.currentScanner(meta, secret, fingerprint) || !time.Now().Before(r.TLS.PeerCertificates[0].NotAfter)) {
		bad(w, 401, "scanner authority changed during request")
		return
	}
	if status == 429 {
		w.Header().Set("Retry-After", "60")
	}
	for name, values := range captured.Header() {
		w.Header()[name] = values
	}
	w.WriteHeader(status)
	w.Write(captured.body.Bytes())
}

func (s *ScannerRuntime) Statistics() map[string]any {
	return map[string]any{"enabled": true, "active_connections": len(s.connectionSlots), "active_requests": len(s.concurrent), "transport_rejected": s.transportRejected.Load(), "tls_rejected": s.tlsRejected.Load(), "requests_per_minute": s.config.RequestsPerMinute, "connections_per_minute": s.config.ConnectionsPerMinute, "max_concurrent": s.config.MaxConcurrent}
}
