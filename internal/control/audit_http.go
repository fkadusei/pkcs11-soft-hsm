package control

import (
	"encoding/json"
	"errors"
	"example.com/soft-hsm/internal/auditlog"
	"net/http"
	"strconv"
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
	mux.HandleFunc("GET /api/v1/audit/records", s.auditObserver(func(w http.ResponseWriter, r *http.Request, p Principal) {
		query := r.URL.Query()
		after, e1 := strconv.ParseInt(query.Get("after"), 10, 64)
		through, e2 := strconv.ParseInt(query.Get("through"), 10, 64)
		if e1 != nil || e2 != nil || after < 0 || through < after || len(query) != 2 || len(query["after"]) != 1 || len(query["through"]) != 1 {
			bad(w, 400, "after and through must be explicit nonnegative sequence bounds")
			return
		}
		page, err := s.Store.auditPage(after, through)
		if err != nil {
			bad(w, 409, "witnessed journal range unavailable")
			return
		}
		if !s.Store.currentPrincipal(p) || s.Gateway != nil && s.Gateway.Partition != nil && !s.Gateway.Partition.Access(p) {
			bad(w, 403, "audit observer access ended")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 200, page)
	}))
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

// This transport does not publish checkpoints or attest to local metadata. Its
// reader verifies the bounded records against independent witness evidence.
func (s *Store) auditPage(after, through int64) (auditlog.Page, error) {
	page := auditlog.Page{Version: 1, Profile: auditlog.Profile, After: after, Through: through, Next: after, Records: []auditlog.Record{}}
	if s.auditClient == nil {
		return page, errors.New("witnessed journal required")
	}
	page.Stream = s.auditClient.Config().Stream
	var tail int64
	if e := s.DB.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit_trail").Scan(&tail); e != nil || through > tail {
		return page, errors.New("range exceeds retained source")
	}
	rows, e := s.DB.Query("SELECT record FROM audit_trail WHERE sequence>? AND sequence<=? ORDER BY sequence LIMIT ?", after, through, auditlog.PageSize)
	if e != nil {
		return page, e
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var record auditlog.Record
		if e = rows.Scan(&raw); e != nil {
			return page, e
		}
		if len(raw) > 16384 || json.Unmarshal([]byte(raw), &record) != nil || record.Sequence != page.Next+1 {
			return page, errors.New("invalid journal range")
		}
		page.Records = append(page.Records, record)
		page.Next = record.Sequence
	}
	if e = rows.Err(); e != nil {
		return page, e
	}
	if page.Next == after && after < through {
		return page, errors.New("journal range missing")
	}
	return page, nil
}
