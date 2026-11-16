package control

import (
	"net/http"
	"strings"
)

// Diagnostics deliberately remain available during witness outages. They grant
// no engine or mutation access and must not be presented as audited operations.
func (s *Server) auditObserver(fn func(http.ResponseWriter, *http.Request, Principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var p Principal
		var err error
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			p, err = s.Store.Authenticate(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		} else {
			cookie, e := r.Cookie("hsm_session")
			err = e
			if e == nil {
				p, err = s.Store.Cookie(cookie.Value)
			}
		}
		if err != nil {
			bad(w, 401, "authentication required")
			return
		}
		if p.Role != "administrator" && p.Role != "auditor" {
			bad(w, 403, "audit observer role required")
			return
		}
		if s.Gateway != nil && s.Gateway.Partition != nil && !s.Gateway.Partition.Access(p) {
			bad(w, 403, "active partition membership required")
			return
		}
		fn(w, r, p)
	}
}
func (s *Server) auditRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/audit/integrity", s.auditObserver(func(w http.ResponseWriter, r *http.Request, p Principal) { respond(w, 200, s.Store.AuditIntegrity()) }))
	mux.HandleFunc("GET /api/v1/audit/export", s.auditObserver(func(w http.ResponseWriter, r *http.Request, p Principal) {
		through, err := s.Store.auditExportBoundary()
		if err != nil {
			bad(w, 409, "witnessed audit disabled or local verification failed")
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Disposition", "attachment; filename=audit.jsonl")
		authorized := func() bool {
			if r.Context().Err() != nil || !s.Store.currentPrincipal(p) {
				return false
			}
			return s.Gateway == nil || s.Gateway.Partition == nil || s.Gateway.Partition.Access(p)
		}
		if s.Store.writeAuditSnapshot(w, through, authorized) != nil {
			panic(http.ErrAbortHandler)
		}
	}))
}
