package control

import (
	"encoding/json"
	"net/http"
	"strings"
)

type credentialRequest struct {
	Name string `json:"name"`
	Role string `json:"role"`
	TTL  int64  `json:"ttl_seconds"`
}

func (s *Store) Credentials() ([]CredentialMetadata, error) {
	rows, e := s.DB.Query("SELECT name FROM identities ORDER BY name")
	if e != nil {
		return nil, e
	}
	var names []string
	for rows.Next() {
		var name string
		if e = rows.Scan(&name); e != nil {
			rows.Close()
			return nil, e
		}
		names = append(names, name)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	result := []CredentialMetadata{}
	for _, name := range names {
		m, e := s.CredentialMetadata(name)
		if e != nil {
			return nil, e
		}
		result = append(result, m)
	}
	return result, nil
}
func (s *Server) issue(w http.ResponseWriter, r *http.Request, name, kind string) {
	var b credentialRequest
	if !decode(w, r, &b) {
		return
	}
	if name != "" {
		if b.Name != "" || b.Role != "" {
			bad(w, 400, "name and role are fixed for this action")
			return
		}
		b.Name = name
	}
	issue, e := s.Store.IssueCredential(b.Name, b.Role, b.TTL, kind)
	if e != nil {
		bad(w, 409, e.Error())
		return
	}
	respond(w, 201, issue)
}

// Activation accepts only possession of the pending credential. It grants no other API access.
func (s *Server) activate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var b struct {
		ID string `json:"issue_id"`
	}
	if !decode(w, r, &b) {
		return
	}
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(secret) != 64 || len(b.ID) != 64 {
		bad(w, 401, "invalid activation proof")
		return
	}
	var name string
	// Validate proof before audit attribution; never log the issue ID or secret.
	if e := s.Store.DB.QueryRow("SELECT name FROM credential_issues WHERE id=? AND hash=?", b.ID, Hash(secret)).Scan(&name); e != nil {
		bad(w, 401, "invalid activation proof")
		return
	}
	id, e := s.Store.Intent(name+":pending", "management:POST /api/v1/credentials/activate", "", 0)
	if e != nil {
		bad(w, 503, "audit unavailable")
		return
	}
	meta, e := s.Store.ActivateCredential(b.ID, secret)
	status := 200
	if e != nil {
		status = 409
	}
	if s.Store.Complete(id, "completed", uint64(status), "") != nil {
		bad(w, 503, "audit completion unavailable; activation can be resumed with the same saved issue")
		return
	}
	if e != nil {
		bad(w, status, e.Error())
		return
	}
	respond(w, 200, meta)
}
func (s *Server) onboarding(w http.ResponseWriter, r *http.Request, p Principal) {
	m, e := s.Store.CredentialMetadata(p.Name)
	if e != nil {
		bad(w, 503, "credential metadata unavailable")
		return
	}
	var raw string
	var completed any
	if e = s.Store.DB.QueryRow("SELECT value FROM settings WHERE name='onboarding'").Scan(&raw); e == nil {
		if json.Unmarshal([]byte(raw), &completed) != nil {
			bad(w, 503, "invalid onboarding state")
			return
		}
	}
	respond(w, 200, map[string]any{"credential": m, "setup": completed, "default_ttl_seconds": defaultCredentialTTL, "activation_window_seconds": activationWindow, "steps": []string{"Save the bootstrap credential to a private file using hsmctl credential save.", "Create an individual administrator with hsmctl credential onboard; saving precedes activation.", "Verify the new credential and rehearse recovery with another administrator or a trusted cluster operator.", "Complete setup with the individual administrator; optionally retire bootstrap access."}})
}
