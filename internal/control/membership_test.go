package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testAssignment(t *testing.T, s *Store, p *PartitionRuntime, name string) leaseBinding {
	t.Helper()
	owner := "test-owner"
	var count int
	_ = s.DB.QueryRow("SELECT COUNT(*) FROM identities WHERE name=?", owner).Scan(&count)
	if count == 0 {
		if _, err := s.CreateIdentity(owner, "operator", 31536000); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.SetMember(owner, 31536000); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Assign(name, owner, 31536000); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	binding, err := p.bindingLocked(name)
	p.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return binding
}
func testBinding(t *testing.T, s *Store, name string, b leaseBinding) {
	t.Helper()
	_, err := s.DB.Exec("INSERT INTO application_lease_bindings VALUES(?,?,?,?,?)", name, b.Owner, b.Member, b.Assignment, b.Credential)
	if err != nil {
		t.Fatal(err)
	}
}
func TestPartitionMembershipHTTPAndLateRevocation(t *testing.T) {
	s := testStore(t)
	runtime, err := NewPartitionRuntime(s, "alpha", "/run/gateway", "/module", []string{"signer"})
	if err != nil {
		t.Fatal(err)
	}
	_ = runtime.Start()
	admin, _ := s.CreateIdentity("owner-admin", "administrator", 86400)
	operator, _ := s.CreateIdentity("operator", "operator", 86400)
	auditor, _ := s.CreateIdentity("auditor", "auditor", 86400)
	server := &Server{Store: s, Gateway: &Gateway{Partition: runtime}}
	request := func(secret, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w
	}
	for _, secret := range []string{admin, operator, auditor} {
		if w := request(secret, "GET", "/api/v1/policy", ""); w.Code != 403 {
			t.Fatal("implicit data access", w.Code)
		}
	}
	if w := request(admin, "PUT", "/api/v1/partition/members/operator", `{"ttl_seconds":3600}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(operator, "GET", "/api/v1/policy", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := request(operator, "PUT", "/api/v1/partition/members/auditor", `{"ttl_seconds":3600}`); w.Code != 403 {
		t.Fatal("member escalated", w.Code)
	}
	if w := request(admin, "PUT", "/api/v1/partition/members/auditor", `{"ttl_seconds":3600}`); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := request(admin, "PUT", "/api/v1/partition/assignments/signer", `{"owner":"auditor","ttl_seconds":3600}`); w.Code != 409 {
		t.Fatal("auditor got native authority", w.Code)
	}
	if w := request(admin, "PUT", "/api/v1/partition/assignments/signer", `{"owner":"operator","ttl_seconds":3600}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(admin, "DELETE", "/api/v1/partition/members/operator", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := request(operator, "GET", "/api/v1/policy", ""); w.Code != 403 {
		t.Fatal("removed member retained access", w.Code)
	}
	if w := request(operator, "GET", "/api/v1/credentials", ""); w.Code != 200 {
		t.Fatal("removed member cannot rotate/recover own identity", w.Code)
	}
	_, _ = runtime.SetMember("operator", 3600)
	principal, _ := s.Authenticate(operator)
	mux := server.Handler() // Exercise the response observer on an actual registered route below.
	_ = mux
	testMux := httpMuxForLateRevocation(server, principal)
	r := httptest.NewRequest("GET", "/api/v1/late-proof", nil)
	r.Header.Set("Authorization", "Bearer "+operator)
	w := httptest.NewRecorder()
	testMux.ServeHTTP(w, r)
	if w.Code != 403 || strings.Contains(w.Body.String(), "sensitive-metadata") {
		t.Fatal("stale success exposed", w.Code, w.Body.String())
	}
	var reason, status string
	var rv int
	if err = s.DB.QueryRow("SELECT status,rv,reason FROM audit WHERE function='management:GET /api/v1/late-proof'").Scan(&status, &rv, &reason); err != nil || status != "completed" || rv != 200 || reason == "" {
		t.Fatal(status, rv, reason, err)
	}
}
func TestPartitionCredentialAndMembershipBinding(t *testing.T) {
	s := testStore(t)
	p, err := NewPartitionRuntime(s, "alpha", "/run/gateway", "/module", []string{"signer"})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Start()
	binding := testAssignment(t, s, p, "signer")
	_, err = s.DB.Exec("INSERT INTO application_grants VALUES('signer','generation',9999999999,'active')")
	if err != nil {
		t.Fatal(err)
	}
	testBinding(t, s, "signer", binding)
	p.mu.Lock()
	valid := p.bindingValidLocked("signer")
	p.mu.Unlock()
	if !valid {
		t.Fatal("valid owner binding denied")
	}
	_, _ = s.DB.Exec("UPDATE identity_lifecycle SET generation=generation+1 WHERE name='test-owner'")
	p.mu.Lock()
	valid = p.bindingValidLocked("signer")
	p.mu.Unlock()
	if valid {
		t.Fatal("credential rotation retained old grant")
	}
	_, _ = s.DB.Exec("UPDATE identity_lifecycle SET generation=generation-1 WHERE name='test-owner'")
	_, _ = s.DB.Exec("UPDATE application_assignments SET generation=generation+1")
	p.mu.Lock()
	valid = p.bindingValidLocked("signer")
	p.mu.Unlock()
	if valid {
		t.Fatal("assignment transfer retained old grant")
	}
	raw, _ := json.Marshal(binding)
	if strings.Contains(string(raw), "hash") {
		t.Fatal("binding serialized secret hash")
	}
}

func httpMuxForLateRevocation(server *Server, p Principal) *http.ServeMux {
	mux := http.NewServeMux()
	server.route(mux, "GET /api/v1/late-proof", "read", func(w http.ResponseWriter, r *http.Request, _ Principal) {
		_ = server.Gateway.Partition.RemoveMember(p.Name)
		respond(w, 200, map[string]string{"value": "sensitive-metadata"})
	})
	return mux
}

func TestEndpointCustodySurvivesIdentityDeletion(t *testing.T) {
	s := testStore(t)
	p, err := NewPartitionRuntime(s, "alpha", "/run/gateway", "/module", []string{"signer", "other"})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Start()
	testAssignment(t, s, p, "signer")
	_, err = s.CreateIdentity("different-owner", "operator", 86400)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.SetMember("different-owner", 3600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Assign("signer", "different-owner", 3600); err == nil {
		t.Fatal("old socket reused by a different identity")
	}
	if _, err = s.DB.Exec("DELETE FROM identities WHERE name='test-owner'"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateIdentity("test-owner", "operator", 86400); err != nil {
		t.Fatal(err)
	}
	_, err = p.SetMember("test-owner", 3600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Assign("signer", "test-owner", 3600); err == nil {
		t.Fatal("recycled name inherited old endpoint custody")
	}
	if _, err = p.Assign("other", "test-owner", 3600); err != nil {
		t.Fatal("fresh endpoint denied", err)
	}
}

func TestPartitionControlRoutesAreExplicit(t *testing.T) {
	admin := Principal{Role: "administrator"}
	for _, pattern := range []string{"GET /api/v1/identities-extra", "GET /api/v1/tokens/{serial}/applications", "POST /api/v1/credentials/issues-extra", "GET /api/v1/partition/keys"} {
		if partitionControl(pattern, admin) {
			t.Fatal("data route implicitly exempted", pattern)
		}
	}
}
