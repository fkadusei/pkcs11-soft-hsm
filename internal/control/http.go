package control

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"example.com/soft-hsm/internal/p11"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type Server struct {
	Scanner  *ScannerRuntime
	Store    *Store
	Gateway  *Gateway
	TokenDir string
	WebDir   string
	DocsDir  string
	runMu    sync.Mutex
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

func respond(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
func bad(w http.ResponseWriter, status int, msg string) {
	respond(w, status, map[string]string{"error": msg})
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		bad(w, 415, "application/json required")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 96<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		bad(w, 400, "invalid JSON request")
		return false
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		bad(w, 400, "one JSON object required")
		return false
	}
	return true
}
func can(role, permission string) bool {
	if role == "administrator" {
		return true
	}
	switch permission {
	case "read":
		return role == "security-officer" || role == "operator" || role == "auditor"
	case "operate":
		return role == "security-officer" || role == "operator"
	case "security":
		return role == "security-officer"
	default:
		return false
	}
}
func (s *Server) route(mux *http.ServeMux, pattern, permission string, fn func(http.ResponseWriter, *http.Request, Principal)) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		var p Principal
		var err error
		bearer := strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
		if bearer {
			p, err = s.Store.Authenticate(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		} else {
			var c *http.Cookie
			c, err = r.Cookie("hsm_session")
			if err == nil {
				p, err = s.Store.Cookie(c.Value)
			}
		}
		if err != nil {
			bad(w, 401, "authentication required")
			return
		}
		if !bearer && r.Method != "GET" && r.Header.Get("Origin") != "http://"+r.Host {
			bad(w, 403, "same-origin request required")
			return
		}
		actor := p.Name + ":" + p.Role
		id, err := s.Store.Intent(actor, "management:"+pattern, "", 0)
		if err != nil {
			bad(w, 503, "audit unavailable")
			return
		}
		if !can(p.Role, permission) {
			_ = s.Store.Complete(id, "denied", 403, "management role denied")
			bad(w, 403, "role does not permit this action")
			return
		}
		scope := s.Gateway.Partition
		scoped := scope != nil && !partitionControl(pattern, p)
		if scoped && !scope.Access(p) {
			_ = s.Store.Complete(id, "denied", 403, "partition membership required")
			bad(w, 403, "active partition membership required")
			return
		}
		// A completion observer records the actual HTTP result without logging request bodies.
		recorder := &statusWriter{headers: make(http.Header), status: 200, auditID: id}
		fn(recorder, r, p)
		reason := ""
		identityLost := scope != nil && !s.Store.currentPrincipal(p)
		authorityLost := identityLost || scoped && !scope.Access(p)
		if authorityLost {
			reason = "partition authority lost during request; inspect actual outcome before retry"
		}
		if err = s.Store.Complete(id, "completed", uint64(recorder.status), reason); err != nil {
			bad(w, 503, "audit completion unavailable; inspect intent before retrying mutations")
			return
		}
		if identityLost {
			bad(w, 401, "credential authority changed during request; inspect audit before retry")
			return
		}
		if authorityLost {
			bad(w, 403, "partition authority changed during request; inspect audit before retry")
			return
		}
		for name, values := range recorder.headers {
			w.Header()[name] = values
		}
		w.WriteHeader(recorder.status)
		_, _ = w.Write(recorder.body.Bytes())
	})
}

type statusWriter struct {
	auditID int64
	headers http.Header
	body    bytes.Buffer
	status  int
}

func (w *statusWriter) Header() http.Header         { return w.headers }
func (w *statusWriter) Write(b []byte) (int, error) { return w.body.Write(b) }

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
}

func (s *Server) worker(w http.ResponseWriter, r p11.Request, restart bool, p Principal) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	data, err := runWorkerAs(r, "", 0, &p)
	if err != nil {
		bad(w, 422, err.Error())
		return
	}
	if r.Action == "set-pin" {
		if err = s.Store.RecordPinChange(r.Token); err != nil {
			bad(w, 503, "PIN changed, but reminder metadata could not be saved; inspect audit before retrying")
			return
		}
	}
	if restart {
		if err = s.maintenance(func() error { return nil }); err != nil {
			bad(w, 503, err.Error())
			return
		}
	}
	respond(w, 200, data)
}
func (s *Server) maintenance(work func() error) error {
	err := s.Store.Barrier(func() error {
		if err := s.Gateway.Stop(); err != nil {
			return err
		}
		s.Store.mu.Lock()
		s.Store.sessions = map[int]map[uint64]string{}
		s.Store.sessionBirth = map[int]uint64{}
		s.Store.mu.Unlock()
		return work()
	})
	startErr := s.Gateway.Start()
	if err != nil {
		return err
	}
	return startErr
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.auditRoutes(mux)
	s.scannerRoutes(mux)
	mux.HandleFunc("POST /api/v1/credentials/activate", s.activate)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !s.Gateway.Ready() || !policyReady() {
			bad(w, 503, "gateway unavailable")
			return
		}
		respond(w, 200, map[string]string{"status": "ready", "engine": EngineVersion})
	})
	mux.HandleFunc("POST /api/v1/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "http://"+r.Host {
			bad(w, 403, "same-origin request required")
			return
		}
		var body struct {
			Token string `json:"token"`
		}
		if !decode(w, r, &body) {
			return
		}
		p, err := s.Store.Authenticate(body.Token)
		if err != nil {
			bad(w, 401, "invalid credential")
			return
		}
		secret, maxAge, err := s.Store.NewSession(p)
		if err != nil {
			bad(w, 503, "session creation failed")
			return
		}

		http.SetCookie(w, &http.Cookie{Name: "hsm_session", Value: secret, Path: "/api/v1", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
		respond(w, 200, p)
	})
	s.route(mux, "DELETE /api/v1/session", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if c, e := r.Cookie("hsm_session"); e == nil {
			_, _ = s.Store.DB.Exec("DELETE FROM cookies WHERE hash=?", Hash(c.Value))
		}
		http.SetCookie(w, &http.Cookie{Name: "hsm_session", Path: "/api/v1", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		respond(w, 200, map[string]bool{"signed_out": true})
	})
	// Opt-in partition prototype. Every existing API route already belongs to
	// this partition's private authority database; no header selects another store.
	s.route(mux, "GET /api/v1/partition", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		runtime := s.Gateway.Partition
		if runtime == nil {
			respond(w, 200, map[string]any{"enabled": false, "access": true})
			return
		}
		member, err := runtime.Member(p.Name)
		var own any
		if err == nil {
			own = member
		} else if err != sql.ErrNoRows {
			bad(w, 503, "membership store unavailable")
			return
		}
		applications := []string{}
		if p.Role == "administrator" {
			for name := range runtime.allowed {
				applications = append(applications, name)
			}
			sort.Strings(applications)
		}
		respond(w, 200, map[string]any{"enabled": true, "partition": runtime.ID, "partition_uid": runtime.UID, "access": runtime.Access(p), "membership": own, "preprovisioned_applications": applications, "administrator": p.Role == "administrator"})
	})
	s.route(mux, "GET /api/v1/partition/members", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if s.Gateway.Partition == nil {
			bad(w, 404, "partition mode is not enabled")
			return
		}
		members, err := s.Gateway.Partition.Members()
		if err != nil {
			bad(w, 503, "membership store unavailable")
			return
		}
		respond(w, 200, members)
	})
	s.route(mux, "PUT /api/v1/partition/members/{name}", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if s.Gateway.Partition == nil {
			bad(w, 404, "partition mode is not enabled")
			return
		}
		var body struct {
			TTL int64 `json:"ttl_seconds"`
		}
		if !decode(w, r, &body) {
			return
		}
		member, err := s.Gateway.Partition.SetMember(r.PathValue("name"), body.TTL)
		if err != nil {
			bad(w, 409, err.Error())
			return
		}
		respond(w, 200, member)
	})
	s.route(mux, "DELETE /api/v1/partition/members/{name}", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if s.Gateway.Partition == nil {
			bad(w, 404, "partition mode is not enabled")
			return
		}
		if err := s.Gateway.Partition.RemoveMember(r.PathValue("name")); err != nil {
			bad(w, 409, "membership revocation unavailable")
			return
		}
		respond(w, 200, map[string]bool{"revoked": true})
	})
	s.route(mux, "GET /api/v1/partition/assignments", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if s.Gateway.Partition == nil {
			bad(w, 404, "partition mode is not enabled")
			return
		}
		owner := p.Name
		if p.Role == "administrator" || p.Role == "auditor" {
			owner = ""
		}
		assignments, err := s.Gateway.Partition.Assignments(owner)
		if err != nil {
			bad(w, 503, "assignment store unavailable")
			return
		}
		respond(w, 200, assignments)
	})
	s.route(mux, "PUT /api/v1/partition/assignments/{name}", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if s.Gateway.Partition == nil {
			bad(w, 404, "partition mode is not enabled")
			return
		}
		var body struct {
			Owner string `json:"owner"`
			TTL   int64  `json:"ttl_seconds"`
		}
		if !decode(w, r, &body) {
			return
		}
		assignment, err := s.Gateway.Partition.Assign(r.PathValue("name"), body.Owner, body.TTL)
		if err != nil {
			bad(w, 409, err.Error())
			return
		}
		respond(w, 200, assignment)
	})
	s.route(mux, "DELETE /api/v1/partition/assignments/{name}", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if s.Gateway.Partition == nil {
			bad(w, 404, "partition mode is not enabled")
			return
		}
		if err := s.Gateway.Partition.Unassign(r.PathValue("name")); err != nil {
			bad(w, 409, "assignment revocation unavailable")
			return
		}
		respond(w, 200, map[string]bool{"revoked": true})
	})

	s.route(mux, "GET /api/v1/applications", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		runtime := s.Gateway.Partition
		if runtime == nil {
			bad(w, 404, "partition mode is not enabled")
			return
		}
		grants, err := runtime.Grants()
		if err != nil {
			bad(w, 503, "application registry unavailable")
			return
		}
		if p.Role != "administrator" && p.Role != "auditor" {
			filtered := []ApplicationGrant{}
			for _, g := range grants {
				if g.Owner == p.Name {
					filtered = append(filtered, g)
				}
			}
			grants = filtered
		}
		respond(w, 200, map[string]any{"partition": runtime.ID, "partition_uid": runtime.UID, "applications": grants, "experimental": true})
	})
	s.route(mux, "POST /api/v1/applications", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		runtime := s.Gateway.Partition
		if runtime == nil {
			bad(w, 404, "partition mode is not enabled")
			return
		}
		var body struct {
			Name string `json:"name"`
			TTL  int64  `json:"ttl_seconds"`
		}
		if !decode(w, r, &body) {
			return
		}
		if !runtime.CanManageApplication(p, body.Name) {
			bad(w, 403, "only the assigned owner or administrator may admit this application")
			return
		}
		grant, err := runtime.Register(body.Name, body.TTL)
		if err != nil {
			bad(w, 409, err.Error())
			return
		}
		respond(w, 201, grant)
	})
	s.route(mux, "DELETE /api/v1/applications/{name}", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		runtime := s.Gateway.Partition
		if runtime == nil {
			bad(w, 404, "partition mode is not enabled")
			return
		}
		if !runtime.CanManageApplication(p, r.PathValue("name")) {
			bad(w, 403, "only the assigned owner or administrator may revoke this application")
			return
		}
		if err := runtime.Revoke(r.PathValue("name")); err != nil {
			bad(w, 503, "application revocation unavailable")
			return
		}
		respond(w, 200, map[string]bool{"revoked": true})
	})

	s.route(mux, "GET /api/v1/me", "read", func(w http.ResponseWriter, r *http.Request, p Principal) { respond(w, 200, p) })
	s.route(mux, "GET /api/v1/runtime", "read", s.serveRuntime)

	s.route(mux, "GET /api/v1/key-policy", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		respond(w, 200, map[string]any{"enabled": s.Store.keyPolicy, "mode": "sign-only-v1", "backend_binding": "file-object-ref-v1", "experimental": true})
	})
	s.route(mux, "GET /api/v1/key-policy/keys", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if !s.Store.keyPolicy {
			bad(w, 404, "P2 is not enabled")
			return
		}
		keys, err := s.Store.logicalKeys(p)
		if err != nil {
			bad(w, 503, "key registry unavailable")
			return
		}
		respond(w, 200, keys)
	})
	s.route(mux, "POST /api/v1/key-policy/keys", "security", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if !s.Store.keyPolicy {
			bad(w, 404, "P2 is not enabled")
			return
		}
		var body struct {
			Token     string `json:"token"`
			PIN       string `json:"pin"`
			Owner     string `json:"owner"`
			Algorithm string `json:"algorithm"`
			Label     string `json:"label"`
		}
		if !decode(w, r, &body) {
			return
		}
		s.runMu.Lock()
		defer s.runMu.Unlock()
		key, nonce, err := s.Store.beginLogicalKey(p, body.Token, body.Owner, body.Algorithm, body.Label)
		if err != nil {
			bad(w, 409, err.Error())
			return
		}
		if err = s.attachKeyAudit(w, key.ID); err != nil {
			bad(w, 503, "key audit unavailable")
			return
		}
		request := p11.Request{Action: "generate-managed", Token: body.Token, PIN: body.PIN, Algorithm: body.Algorithm, Label: body.Label}
		if body.Algorithm == "RSA" {
			request.Bits = 2048
		} else {
			request.ParameterSet = "65"
		}
		data, err := runWorkerAs(request, "", 45*time.Second, &p, key.ID, nonce)
		body.PIN = ""
		if err != nil {
			bad(w, 422, "key generation did not activate registry binding; pending objects remain quarantined; inspect audit")
			return
		}
		key, err = s.Store.activateLogicalKey(key.ID, data)
		if err != nil {
			bad(w, 503, "key created but registry activation uncertain; inspect pending evidence before retry")
			return
		}
		respond(w, 201, key)
	})
	s.route(mux, "GET /api/v1/key-policy/keys/{id}/grants", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if !s.Store.keyPolicy {
			bad(w, 404, "P2 is not enabled")
			return
		}
		grants, err := s.Store.keyGrants(p, r.PathValue("id"))
		if err != nil {
			bad(w, 403, "visible logical key required")
			return
		}
		respond(w, 200, grants)
	})
	s.route(mux, "PUT /api/v1/key-policy/keys/{id}/grants/{application}", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if !s.Store.keyPolicy {
			bad(w, 404, "P2 is not enabled")
			return
		}
		var body struct {
			TTL int64 `json:"ttl_seconds"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := s.attachKeyAudit(w, r.PathValue("id")); err != nil {
			bad(w, 503, "key audit unavailable")
			return
		}
		grant, err := s.Store.grantKey(p, r.PathValue("id"), r.PathValue("application"), body.TTL)
		if err != nil {
			bad(w, 409, err.Error())
			return
		}
		respond(w, 200, grant)
	})
	s.route(mux, "DELETE /api/v1/key-policy/keys/{id}/grants/{application}", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if !s.Store.keyPolicy {
			bad(w, 404, "P2 is not enabled")
			return
		}
		if err := s.attachKeyAudit(w, r.PathValue("id")); err != nil {
			bad(w, 503, "key audit unavailable")
			return
		}
		if err := s.Store.revokeKey(p, r.PathValue("id"), r.PathValue("application")); err != nil {
			bad(w, 403, "owned logical key required")
			return
		}
		respond(w, 200, map[string]bool{"revoked": true})
	})
	s.route(mux, "DELETE /api/v1/key-policy/keys/{id}", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if !s.Store.keyPolicy {
			bad(w, 404, "P2 is not enabled")
			return
		}
		key, err := s.Store.logicalKey("id=?", r.PathValue("id"))
		if err != nil || !s.Store.keyOwner(p, key) {
			bad(w, 403, "owned logical key required")
			return
		}
		if err = s.attachKeyAudit(w, key.ID); err != nil {
			bad(w, 503, "key audit unavailable")
			return
		}
		if _, err = s.Store.DB.Exec("UPDATE logical_keys SET state='retired',version=version+1 WHERE id=?", key.ID); err != nil {
			bad(w, 503, "retirement unavailable")
			return
		}
		respond(w, 200, map[string]bool{"retired": true, "physical_objects_preserved": true})
	})
	s.route(mux, "GET /api/v1/status", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		ready := s.Gateway.Ready() && policyReady()
		s.Store.mu.Lock()
		defer s.Store.mu.Unlock()
		s.Store.reapSessionsLocked()
		n := 0
		for _, sessions := range s.Store.sessions {
			n += len(sessions)
		}
		respond(w, 200, map[string]any{"audit_profile": s.Store.AuditProfile(), "crypto_profile": "legacy", "fips_validation": "unvalidated", "crypto_extensions": s.Store.cryptoExtensions(), "backend_extensions": []string{"file-object-ref-v1"}, "key_policy": s.Store.keyPolicy, "engine": EngineVersion, "pkcs11": s.Store.interfaceCoverage(), "gateway_ready": ready, "active_calls": s.Store.active, "sessions": n, "maintenance": s.Store.quiesced, "faults": s.Store.Faults, "policy": s.Store.Policy})
	})
	s.route(mux, "GET /api/v1/tokens", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		s.worker(w, p11.Request{Action: "tokens"}, false, p)
	})
	s.route(mux, "POST /api/v1/tokens", "security", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			Label string `json:"label"`
			PIN   string `json:"pin"`
			SOPIN string `json:"so_pin"`
		}
		if !decode(w, r, &b) {
			return
		}
		s.worker(w, p11.Request{Action: "init", Label: b.Label, PIN: b.PIN, SOPIN: b.SOPIN}, true, p)
	})
	s.route(mux, "POST /api/v1/tokens/{serial}/reset", "security", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			Label   string `json:"label"`
			PIN     string `json:"pin"`
			SOPIN   string `json:"so_pin"`
			Confirm string `json:"confirm"`
		}
		if !decode(w, r, &b) {
			return
		}
		if b.Confirm != r.PathValue("serial") {
			bad(w, 400, "confirmation must equal token serial")
			return
		}
		s.worker(w, p11.Request{Action: "init", Token: r.PathValue("serial"), Label: b.Label, PIN: b.PIN, SOPIN: b.SOPIN}, true, p)
	})
	s.route(mux, "POST /api/v1/tokens/{serial}/pin", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			PIN    string `json:"pin"`
			NewPIN string `json:"new_pin"`
		}
		if !decode(w, r, &b) {
			return
		}
		s.worker(w, p11.Request{Action: "set-pin", Token: r.PathValue("serial"), PIN: b.PIN, NewPIN: b.NewPIN}, false, p)
	})
	s.route(mux, "POST /api/v1/tokens/{serial}/recover", "security", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			SOPIN  string `json:"so_pin"`
			NewPIN string `json:"new_pin"`
		}
		if !decode(w, r, &b) {
			return
		}
		s.runMu.Lock()
		defer s.runMu.Unlock()
		data, err := runWorkerAs(p11.Request{Action: "init-pin", Token: r.PathValue("serial"), SOPIN: b.SOPIN, NewPIN: b.NewPIN}, "", 0, &p)
		if err != nil {
			bad(w, 422, err.Error())
			return
		}
		if _, err = s.Store.DB.Exec("DELETE FROM lockouts WHERE token=? AND user_type=1", r.PathValue("serial")); err != nil {
			bad(w, 503, "lockout reset failed")
			return
		}
		if err = s.Store.RecordPinChange(r.PathValue("serial")); err != nil {
			bad(w, 503, "PIN recovered, but reminder metadata could not be saved; inspect audit before retrying")
			return
		}
		respond(w, 200, data)
	})
	s.route(mux, "POST /api/v1/tokens/{serial}/keys/inventory", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			PIN string `json:"pin"`
		}
		if !decode(w, r, &b) {
			return
		}
		s.worker(w, p11.Request{Action: "inventory", Token: r.PathValue("serial"), PIN: b.PIN}, false, p)
	})
	s.route(mux, "POST /api/v1/tokens/{serial}/keys", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			PIN          string `json:"pin"`
			Label        string `json:"label"`
			Algorithm    string `json:"algorithm"`
			Bits         int    `json:"bits"`
			ParameterSet string `json:"parameter_set"`
			Extractable  bool   `json:"extractable"`
		}
		if !decode(w, r, &b) {
			return
		}
		s.worker(w, p11.Request{Action: "generate", Token: r.PathValue("serial"), PIN: b.PIN, Label: b.Label, Algorithm: b.Algorithm, Bits: b.Bits, ParameterSet: b.ParameterSet, Extractable: b.Extractable}, false, p)
	})
	s.route(mux, "POST /api/v1/tokens/{serial}/keys/{id}/destroy", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			PIN     string `json:"pin"`
			Confirm string `json:"confirm"`
		}
		if !decode(w, r, &b) {
			return
		}
		if b.Confirm != r.PathValue("id") {
			bad(w, 400, "confirmation must equal key id")
			return
		}
		s.worker(w, p11.Request{Action: "destroy", Token: r.PathValue("serial"), ID: b.Confirm, PIN: b.PIN}, false, p)
	})
	s.route(mux, "GET /api/v1/policy", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		s.Store.mu.Lock()
		defer s.Store.mu.Unlock()
		respond(w, 200, s.Store.Policy)
	})
	s.route(mux, "PUT /api/v1/policy", "security", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b Policy
		if !decode(w, r, &b) {
			return
		}
		if err := ValidatePolicy(b); err != nil {
			bad(w, 400, err.Error())
			return
		}
		s.Store.mu.Lock()
		defer s.Store.mu.Unlock()
		if s.Store.active > 0 {
			bad(w, 409, "wait for active PKCS#11 calls to drain")
			return
		}
		if err := s.Store.SaveSetting("policy", b); err != nil {
			bad(w, 503, "policy persistence failed")
			return
		}
		s.Store.Policy = b
		respond(w, 200, b)
	})
	s.route(mux, "PUT /api/v1/exercises", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b Faults
		if !decode(w, r, &b) {
			return
		}
		if b.LatencyMS < 0 || b.LatencyMS > 5000 || b.SessionLimit < 0 || b.SessionLimit > 1024 {
			bad(w, 400, "latency_ms must be 0..5000; session_limit must be 0..1024")
			return
		}
		s.Store.mu.Lock()
		defer s.Store.mu.Unlock()
		if err := s.Store.SaveSetting("faults", b); err != nil {
			bad(w, 503, "exercise persistence failed")
			return
		}
		s.Store.Faults = b
		respond(w, 200, b)
	})
	s.route(mux, "POST /api/v1/gateway/restart", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		s.runMu.Lock()
		defer s.runMu.Unlock()
		if err := s.maintenance(func() error { return nil }); err != nil {
			bad(w, 503, err.Error())
			return
		}
		respond(w, 200, map[string]bool{"restarted": true})
	})
	s.route(mux, "GET /api/v1/probe", "read", s.probe)
	s.route(mux, "POST /api/v1/probe", "operate", s.probe)
	s.route(mux, "GET /api/v1/stateful/budgets", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		report, err := s.Store.StatefulBudgets()
		if err != nil {
			bad(w, 503, "witnessed signing budget unavailable")
			return
		}
		respond(w, 200, report)
	})
	s.route(mux, "PUT /api/v1/stateful/budgets/policy", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var policy StatefulBudgetPolicy
		if !decode(w, r, &policy) {
			return
		}
		if err := policy.validate(); err != nil {
			bad(w, 422, err.Error())
			return
		}
		if !s.Store.stateful {
			bad(w, 409, "stateful signing profile is not enabled")
			return
		}
		if err := s.Store.SetStatefulBudgetPolicy(policy); err != nil {
			bad(w, 503, "witnessed signing budget policy unavailable")
			return
		}
		respond(w, 200, policy)
	})
	s.route(mux, "GET /api/v1/audit", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		events, err := s.Store.Events(250)
		if err != nil {
			bad(w, 503, "audit unavailable")
			return
		}
		respond(w, 200, s.Store.p2VisibleEvents(p, events))
	})
	s.route(mux, "GET /api/v1/identities", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		users, err := s.Store.Credentials()
		if err != nil {
			bad(w, 503, "identity store unavailable")
			return
		}
		respond(w, 200, users)
	})
	s.route(mux, "POST /api/v1/identities", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b credentialRequest
		if !decode(w, r, &b) {
			return
		}
		secret, err := s.Store.CreateIdentity(b.Name, b.Role, b.TTL)
		if err != nil {
			bad(w, 409, err.Error())
			return
		}
		respond(w, 201, map[string]any{"identity": map[string]string{"name": b.Name, "role": b.Role}, "credential": secret})
	})
	s.route(mux, "GET /api/v1/credentials", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		m, e := s.Store.CredentialMetadata(p.Name)
		if e != nil {
			bad(w, 503, "credential metadata unavailable")
			return
		}
		respond(w, 200, m)
	})
	s.route(mux, "GET /api/v1/onboarding", "read", s.onboarding)
	s.route(mux, "GET /api/v1/reminders", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		report, e := s.Store.RemindersAt(p, time.Now().Unix())
		if e != nil {
			bad(w, 503, "reminder metadata unavailable")
			return
		}
		respond(w, 200, report)
	})
	s.route(mux, "PUT /api/v1/reminders/preferences", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			Enabled           bool `json:"enabled"`
			CredentialEnabled bool `json:"credential_enabled"`
			IntervalDays      int  `json:"interval_days"`
			WarningDays       int  `json:"warning_days"`
		}
		if !decode(w, r, &b) {
			return
		}
		e := s.Store.SetReminderPreferences(p.Name, ReminderPreferences{Enabled: b.Enabled, CredentialEnabled: b.CredentialEnabled, IntervalDays: b.IntervalDays, WarningDays: b.WarningDays})
		if e != nil {
			bad(w, 400, e.Error())
			return
		}
		respond(w, 200, map[string]bool{"saved": true})
	})
	s.route(mux, "POST /api/v1/reminders/pins", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			Token      string `json:"token"`
			FirstDueAt int64  `json:"first_due_at"`
		}
		if !decode(w, r, &b) {
			return
		}
		if e := s.Store.AddPinReminder(p.Name, b.Token, b.FirstDueAt); e != nil {
			bad(w, 409, e.Error())
			return
		}
		respond(w, 201, map[string]bool{"saved": true})
	})
	s.route(mux, "DELETE /api/v1/reminders/pins/{serial}", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if e := s.Store.RemovePinReminder(p.Name, r.PathValue("serial")); e != nil {
			bad(w, 503, "reminder persistence unavailable")
			return
		}
		respond(w, 200, map[string]bool{"removed": true})
	})
	s.route(mux, "POST /api/v1/reminders/pins/{serial}/confirm", "operate", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			Confirm string `json:"confirm"`
		}
		if !decode(w, r, &b) {
			return
		}
		if b.Confirm != "PIN_CHANGED" {
			bad(w, 400, "confirm must be PIN_CHANGED; never send a PIN here")
			return
		}
		if e := s.Store.ConfirmPinReminder(p.Name, r.PathValue("serial")); e != nil {
			bad(w, 409, e.Error())
			return
		}
		respond(w, 200, map[string]bool{"reported": true})
	})
	s.route(mux, "POST /api/v1/credentials/issues", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) { s.issue(w, r, "", "onboard") })
	s.route(mux, "POST /api/v1/credentials/rotate", "read", func(w http.ResponseWriter, r *http.Request, p Principal) { s.issue(w, r, p.Name, "rotate") })
	s.route(mux, "POST /api/v1/identities/{name}/credentials/recover", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		s.issue(w, r, r.PathValue("name"), "recover")
	})
	s.route(mux, "POST /api/v1/identities/{name}/credentials/revoke", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			Confirm string `json:"confirm"`
		}
		if !decode(w, r, &b) {
			return
		}
		name := r.PathValue("name")
		if b.Confirm != name {
			bad(w, 400, "confirmation must equal identity name")
			return
		}
		if e := s.Store.RevokeCredential(name, p.Name); e != nil {
			bad(w, 409, e.Error())
			return
		}
		respond(w, 200, map[string]bool{"revoked": true})
	})
	s.route(mux, "POST /api/v1/onboarding/complete", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		var b struct {
			Retire bool `json:"retire_bootstrap"`
		}
		if !decode(w, r, &b) {
			return
		}
		if e := s.Store.CompleteOnboarding(p, b.Retire); e != nil {
			bad(w, 409, e.Error())
			return
		}
		s.onboarding(w, r, p)
	})

	s.route(mux, "DELETE /api/v1/identities/{name}", "admin", func(w http.ResponseWriter, r *http.Request, p Principal) {
		name := r.PathValue("name")
		if name == p.Name {
			bad(w, 400, "cannot remove the identity currently authorizing this request")
			return
		}
		tx, err := s.Store.DB.Begin()
		if err != nil {
			bad(w, 503, "identity store unavailable")
			return
		}
		defer tx.Rollback()
		if _, err = tx.Exec("DELETE FROM cookies WHERE name=?", name); err == nil {
			_, err = tx.Exec("DELETE FROM identities WHERE name=?", name)
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			bad(w, 503, "identity removal failed")
			return
		}
		respond(w, 200, map[string]bool{"removed": true})
	})
	s.route(mux, "GET /api/v1/labs", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		rows, err := s.Store.DB.Query("SELECT lab FROM progress WHERE name=? ORDER BY lab", p.Name)
		if err != nil {
			bad(w, 503, "progress unavailable")
			return
		}
		defer rows.Close()
		labs := []string{}
		for rows.Next() {
			var lab string
			if rows.Scan(&lab) == nil {
				labs = append(labs, lab)
			}
		}
		respond(w, 200, labs)
	})
	s.route(mux, "PUT /api/v1/labs/{lab}", "read", func(w http.ResponseWriter, r *http.Request, p Principal) {
		lab := r.PathValue("lab")
		if !identifier.MatchString(lab) {
			bad(w, 400, "invalid lab identifier")
			return
		}
		if _, err := s.Store.DB.Exec("INSERT OR IGNORE INTO progress(name,lab) VALUES(?,?)", p.Name, lab); err != nil {
			bad(w, 503, "progress unavailable")
			return
		}
		respond(w, 200, map[string]string{"completed": lab})
	})
	s.backupRoutes(mux)
	mux.Handle("GET /docs/", http.StripPrefix("/docs/", http.FileServer(http.Dir(s.DocsDir))))
	mux.Handle("GET /", http.FileServer(http.Dir(s.WebDir)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) backupRoutes(mux *http.ServeMux) {
	s.route(mux, "POST /api/v1/backups", "security", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if s.Store.keyPolicy || s.Store.stateful {
			bad(w, 403, "key-policy/stateful profiles require a complete witnessed platform archive; token-only backup is disabled")
			return
		}
		var b struct {
			Recipient string `json:"recipient"`
		}
		if !decode(w, r, &b) {
			return
		}
		s.runMu.Lock()
		defer s.runMu.Unlock()
		var encrypted []byte
		inventory, err := runWorkerAs(p11.Request{Action: "tokens"}, "", 0, &p)
		if err != nil {
			bad(w, 503, "cannot inventory token store before backup")
			return
		}
		var tokens []p11.Token
		if err = json.Unmarshal(inventory, &tokens); err != nil {
			bad(w, 503, "invalid token inventory")
			return
		}
		err = s.maintenance(func() error {
			var err error
			encrypted, err = s.Store.Backup(s.TokenDir, b.Recipient, tokens)
			return err
		})
		if err != nil {
			bad(w, 422, err.Error())
			return
		}
		respond(w, 200, map[string]string{"archive": base64.StdEncoding.EncodeToString(encrypted), "format": "age", "engine": EngineVersion})
	})
	s.route(mux, "POST /api/v1/restores", "security", func(w http.ResponseWriter, r *http.Request, p Principal) {
		if s.Store.keyPolicy || s.Store.stateful {
			bad(w, 403, "key-policy/stateful profiles require full cold recovery; token-only activation is disabled")
			return
		}
		var b struct {
			Archive  string `json:"archive"`
			Identity string `json:"identity"`
			Confirm  string `json:"confirm"`
		}
		if !decode(w, r, &b) {
			return
		}
		if b.Confirm != "RESTORE" {
			bad(w, 400, "confirm must equal RESTORE")
			return
		}
		encrypted, err := base64.StdEncoding.DecodeString(b.Archive)
		if err != nil || len(encrypted) > archiveLimit+65536 {
			bad(w, 400, "invalid or oversized encrypted archive")
			return
		}
		s.runMu.Lock()
		defer s.runMu.Unlock()
		stage, manifest, err := StageRestore(filepath.Dir(filepath.Dir(s.TokenDir)), encrypted, b.Identity)
		if err != nil {
			bad(w, 422, err.Error())
			return
		}
		defer os.RemoveAll(stage)
		partition := ""
		if s.Gateway.Partition != nil {
			partition = s.Gateway.Partition.UID
		}
		if manifest.Partition != partition {
			bad(w, 422, "backup partition does not match this store; cross-partition restore is forbidden")
			return
		}
		// Validate the engine's token metadata against staging before stopping the live gateway.
		cfg := filepath.Join(stage, "softhsm2.conf")
		if err = os.WriteFile(cfg, []byte("directories.tokendir = "+filepath.Join(stage, "tokens")+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0600); err != nil {
			bad(w, 500, "staging configuration failed")
			return
		}
		stagedInventory, stageErr := runWorkerAs(p11.Request{Action: "tokens"}, cfg, 0, &p)
		if stageErr != nil {
			bad(w, 422, "restored token store failed engine validation")
			return
		}
		var actual []p11.Token
		if json.Unmarshal(stagedInventory, &actual) != nil {
			bad(w, 422, "invalid staging inventory")
			return
		}
		valid := map[string]string{}
		for _, token := range actual {
			if token.Initialized {
				valid[token.Serial] = token.Label
			}
		}
		if len(valid) != len(manifest.Tokens) {
			bad(w, 422, "staged tokens do not match backup manifest")
			return
		}
		for _, token := range manifest.Tokens {
			if label, ok := valid[token.Serial]; !ok || label != token.Label {
				bad(w, 422, "staged token identity does not match backup manifest")
				return
			}
		}
		old := s.TokenDir + ".previous"
		if _, err = os.Stat(old); err == nil {
			bad(w, 409, "a previous restore needs operator recovery")
			return
		}
		err = s.maintenance(func() error {
			if err := os.Rename(s.TokenDir, old); err != nil {
				return err
			}
			if err := os.Rename(filepath.Join(stage, "tokens"), s.TokenDir); err != nil {
				_ = os.Rename(old, s.TokenDir)
				return err
			}
			s.Store.mu.Lock()
			defer s.Store.mu.Unlock()
			if err := s.Store.SaveSetting("policy", manifest.Policy); err != nil {
				_ = os.Rename(s.TokenDir, filepath.Join(stage, "tokens"))
				_ = os.Rename(old, s.TokenDir)
				return err
			}
			s.Store.Policy = manifest.Policy
			return nil
		})
		if err != nil {
			bad(w, 503, fmt.Sprintf("restore activation failed: %v; inspect previous store before retry", err))
			return
		}
		if err = os.RemoveAll(old); err != nil {
			bad(w, 500, "restore activated; previous store cleanup failed")
			return
		}
		respond(w, 200, map[string]any{"restored": true, "manifest": manifest, "sessions_invalidated": true})
	})
}

func (s *Server) attachKeyAudit(w http.ResponseWriter, id string) error {
	recorder, ok := w.(*statusWriter)
	if !ok {
		return fmt.Errorf("audit observer required")
	}
	return s.Store.keyAudit(recorder.auditID, Call{ProvisionID: id})
}
