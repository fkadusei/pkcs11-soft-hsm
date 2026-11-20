package control

import (
	"bytes"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"example.com/soft-hsm/internal/auditlog"
	"net/http"
	"sort"
	"time"
)

const scannerAuthority = "scanner-authority-v1"
const scannerMaxTTL int64 = 30 * 24 * 3600
const scannerProbeScope = "probe.read"
const scannerStatusScope = "status.read"
const scannerIntegrityScope = "audit.integrity.read"

type ScannerMetadata struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Generation        int64    `json:"generation"`
	CertificateSHA256 string   `json:"certificate_sha256"`
	Scopes            []string `json:"scopes"`
	ExpiresAt         int64    `json:"expires_at"`
	Revoked           bool     `json:"revoked"`
	State             string   `json:"state"`
}
type ScannerIssue struct {
	ID         string `json:"issue_id"`
	Name       string `json:"name"`
	Credential string `json:"credential,omitempty"`
	ActivateBy int64  `json:"activate_by"`
}
type scannerPending struct {
	ID          string   `json:"id"`
	Hash        string   `json:"hash"`
	Fingerprint string   `json:"fingerprint"`
	Scopes      []string `json:"scopes"`
	TTL         int64    `json:"ttl"`
	Deadline    int64    `json:"deadline"`
	Base        int64    `json:"base"`
	Activated   bool     `json:"activated"`
}
type scannerIdentity struct {
	ScannerMetadata
	Hash    string          `json:"hash"`
	Pending *scannerPending `json:"pending,omitempty"`
}
type scannerState struct {
	Version int               `json:"version"`
	Entries []scannerIdentity `json:"entries"`
}
type scannerQuery interface{ QueryRow(string, ...any) *sql.Row }

func loadScanners(q scannerQuery) (scannerState, error) {
	state := scannerState{Version: 1, Entries: []scannerIdentity{}}
	var raw string
	e := q.QueryRow("SELECT value FROM settings WHERE name=?", scannerAuthority).Scan(&raw)
	if e == sql.ErrNoRows {
		return state, nil
	}
	if e != nil {
		return state, e
	}
	if len(raw) > 1<<20 || auditlog.Decode(bytes.NewReader([]byte(raw)), &state) != nil || state.Version != 1 || len(state.Entries) > 64 {
		return state, errors.New("scanner authority unavailable")
	}
	seen := map[string]bool{}
	ids := map[string]bool{}
	for _, entry := range state.Entries {
		if !identifier.MatchString(entry.Name) || !auditlog.ValidDigest(entry.ID) || seen[entry.Name] || ids[entry.ID] || entry.Generation < 0 {
			return state, errors.New("scanner authority invalid")
		}
		seen[entry.Name] = true
		ids[entry.ID] = true
	}
	return state, nil
}
func validScannerScopes(scopes []string) ([]string, error) {
	if len(scopes) < 1 || len(scopes) > 3 {
		return nil, errors.New("choose explicit scanner read scopes")
	}
	out := append([]string(nil), scopes...)
	sort.Strings(out)
	for i, scope := range out {
		if scope != scannerProbeScope && scope != scannerStatusScope && scope != scannerIntegrityScope || i > 0 && scope == out[i-1] {
			return nil, errors.New("invalid or duplicate scanner scope")
		}
	}
	return out, nil
}
func saveScanners(tx *sql.Tx, state scannerState) error {
	b, e := json.Marshal(state)
	if e != nil || len(b) > 1<<20 {
		return errors.New("scanner authority limit exceeded")
	}
	_, e = tx.Exec("INSERT INTO settings VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", scannerAuthority, string(b))
	return e
}
func scannerMetadata(entry scannerIdentity) ScannerMetadata {
	m := entry.ScannerMetadata
	m.Scopes = append([]string{}, entry.Scopes...)
	switch {
	case entry.Revoked:
		m.State = "revoked"
	case entry.Hash == "":
		m.State = "pending activation"
	case entry.ExpiresAt <= time.Now().Unix():
		m.State = "expired"
	default:
		m.State = "active"
	}
	return m
}
func (s *Store) Scanners() ([]ScannerMetadata, error) {
	state, e := loadScanners(s.DB)
	if e != nil {
		return nil, e
	}
	out := []ScannerMetadata{}
	for _, entry := range state.Entries {
		out = append(out, scannerMetadata(entry))
	}
	return out, nil
}
func (s *Store) IssueScanner(name, fingerprint string, scopes []string, ttl int64, create bool) (ScannerIssue, error) {
	var out ScannerIssue
	if s.partition != nil || s.keyPolicy {
		return out, errors.New("scanner qualification requires unpartitioned storage")
	}
	if !identifier.MatchString(name) || !auditlog.ValidDigest(fingerprint) {
		return out, errors.New("valid scanner name and certificate SHA-256 required")
	}
	scopes, e := validScannerScopes(scopes)
	if e != nil {
		return out, e
	}
	if ttl == 0 {
		ttl = 24 * 3600
	}
	if ttl < 1 || ttl > scannerMaxTTL {
		return out, errors.New("scanner lifetime must be 1 second through 30 days")
	}
	secret, e := RandomSecret()
	if e != nil {
		return out, e
	}
	issueID, e := RandomSecret()
	if e != nil {
		return out, e
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	state, e := loadScanners(tx)
	if e != nil {
		return out, e
	}
	index := -1
	for i, entry := range state.Entries {
		if entry.Name == name {
			index = i
		}
	}
	if create {
		if index >= 0 || len(state.Entries) >= 64 {
			return out, errors.New("scanner already exists or identity budget exhausted")
		}
		id, e := RandomSecret()
		if e != nil {
			return out, e
		}
		state.Entries = append(state.Entries, scannerIdentity{ScannerMetadata: ScannerMetadata{ID: id, Name: name}})
		index = len(state.Entries) - 1
	} else if index < 0 {
		return out, errors.New("scanner not found")
	}
	entry := &state.Entries[index]
	deadline := time.Now().Unix() + 15*60
	entry.Pending = &scannerPending{ID: issueID, Hash: Hash(secret), Fingerprint: fingerprint, Scopes: scopes, TTL: ttl, Deadline: deadline, Base: entry.Generation}
	if e = saveScanners(tx, state); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return ScannerIssue{ID: issueID, Name: name, Credential: secret, ActivateBy: deadline}, nil
}
func (s *Store) ActivateScanner(name, id, proof string) (ScannerMetadata, error) {
	var empty ScannerMetadata
	tx, e := s.DB.Begin()
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	state, e := loadScanners(tx)
	if e != nil {
		return empty, e
	}
	for i := range state.Entries {
		entry := &state.Entries[i]
		if entry.Name != name {
			continue
		}
		p := entry.Pending
		if p == nil || p.ID != id || subtle.ConstantTimeCompare([]byte(p.Hash), []byte(Hash(proof))) != 1 {
			return empty, errors.New("invalid scanner activation proof")
		}
		if p.Activated {
			if entry.Hash == p.Hash && entry.Generation == p.Base+1 && !entry.Revoked && entry.ExpiresAt > time.Now().Unix() {
				return scannerMetadata(*entry), nil
			}
			return empty, errors.New("scanner activation superseded")
		}
		if p.Base != entry.Generation || p.Deadline <= time.Now().Unix() {
			return empty, errors.New("scanner issue expired or superseded")
		}
		entry.Hash = p.Hash
		entry.Generation++
		entry.CertificateSHA256 = p.Fingerprint
		entry.Scopes = p.Scopes
		entry.ExpiresAt = time.Now().Unix() + p.TTL
		entry.Revoked = false
		p.Activated = true
		if e = saveScanners(tx, state); e != nil {
			return empty, e
		}
		if e = tx.Commit(); e != nil {
			return empty, e
		}
		return scannerMetadata(*entry), nil
	}
	return empty, errors.New("scanner not found")
}
func (s *Store) RevokeScanner(name string) error {
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	state, e := loadScanners(tx)
	if e != nil {
		return e
	}
	for i := range state.Entries {
		entry := &state.Entries[i]
		if entry.Name != name {
			continue
		}
		entry.Revoked = true
		entry.Generation++
		entry.Pending = nil
		if e = saveScanners(tx, state); e != nil {
			return e
		}
		return tx.Commit()
	}
	return errors.New("scanner not found")
}
func (s *Store) authenticateScanner(secret, fingerprint string) (ScannerMetadata, string, error) {
	state, e := loadScanners(s.DB)
	if e != nil {
		return ScannerMetadata{}, "scanner:unidentified", e
	}
	actor := "scanner:unidentified"
	for _, entry := range state.Entries {
		if entry.Hash != "" && subtle.ConstantTimeCompare([]byte(entry.Hash), []byte(Hash(secret))) == 1 {
			actor = "scanner:" + entry.ID
			if entry.CertificateSHA256 == fingerprint && !entry.Revoked && entry.ExpiresAt > time.Now().Unix() {
				return scannerMetadata(entry), actor, nil
			}
			return ScannerMetadata{}, actor, errors.New("scanner authentication required")
		}
	}
	return ScannerMetadata{}, actor, errors.New("scanner authentication required")
}
func (s *Store) currentScanner(m ScannerMetadata, secret, fingerprint string) bool {
	current, _, e := s.authenticateScanner(secret, fingerprint)
	return e == nil && current.ID == m.ID && current.Generation == m.Generation
}
func (s *Server) scannerRoutes(mux *http.ServeMux) {
	s.route(mux, "GET /api/v1/scanners/runtime", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if s.Scanner == nil {
			respond(w, 200, map[string]bool{"enabled": false})
			return
		}
		respond(w, 200, s.Scanner.Statistics())
	})
	s.route(mux, "GET /api/v1/scanners", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		out, e := s.Store.Scanners()
		if e != nil {
			bad(w, 503, "scanner authority unavailable")
			return
		}
		respond(w, 200, out)
	})
	s.route(mux, "POST /api/v1/scanners/{name}/issues", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var input struct {
			Certificate string   `json:"certificate_sha256"`
			Scopes      []string `json:"scopes"`
			TTL         int64    `json:"ttl_seconds"`
			Create      bool     `json:"create"`
		}
		if !decode(w, r, &input) {
			return
		}
		out, e := s.Store.IssueScanner(r.PathValue("name"), input.Certificate, input.Scopes, input.TTL, input.Create)
		if e != nil {
			bad(w, 422, "scanner issuance rejected")
			return
		}
		respond(w, 201, out)
	})
	s.route(mux, "POST /api/v1/scanners/{name}/activate", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var input struct {
			ID    string `json:"issue_id"`
			Proof string `json:"proof"`
		}
		if !decode(w, r, &input) {
			return
		}
		out, e := s.Store.ActivateScanner(r.PathValue("name"), input.ID, input.Proof)
		input.Proof = ""
		if e != nil {
			bad(w, 409, "scanner activation rejected")
			return
		}
		respond(w, 200, out)
	})
	s.route(mux, "DELETE /api/v1/scanners/{name}", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if e := s.Store.RevokeScanner(r.PathValue("name")); e != nil {
			bad(w, 422, "scanner revocation rejected")
			return
		}
		respond(w, 200, map[string]bool{"revoked": true})
	})
}
