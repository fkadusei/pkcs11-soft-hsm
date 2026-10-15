package control

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustIssue(t *testing.T, s *Store, name, role, kind string, ttl int64) CredentialIssue {
	t.Helper()
	i, e := s.IssueCredential(name, role, ttl, kind)
	if e != nil {
		t.Fatal(e)
	}
	return i
}
func mustActivate(t *testing.T, s *Store, i CredentialIssue) CredentialMetadata {
	t.Helper()
	m, e := s.ActivateCredential(i.ID, i.Credential)
	if e != nil {
		t.Fatal(e)
	}
	return m
}
func TestCredentialStagingRotationAndSessionInvalidation(t *testing.T) {
	s := testStore(t)
	i := mustIssue(t, s, "dev", "operator", "onboard", 3600)
	if _, e := s.Authenticate(i.Credential); e == nil {
		t.Fatal("pending credential authenticated")
	}
	m := mustActivate(t, s, i)
	if m.Status != "active" || *m.ExpiresAt-*m.ActivatedAt != 3600 {
		t.Fatal(m)
	}
	p, e := s.Authenticate(i.Credential)
	if e != nil {
		t.Fatal(e)
	}
	cookie, age, e := s.NewSession(p)
	if e != nil || age > 1800 {
		t.Fatal(e, age)
	}
	if _, e = s.Cookie(cookie); e != nil {
		t.Fatal(e)
	}
	r := mustIssue(t, s, "dev", "", "rotate", 120)
	if _, e = s.Authenticate(i.Credential); e != nil {
		t.Fatal("old credential invalid before activation")
	}
	if _, e = s.Authenticate(r.Credential); e == nil {
		t.Fatal("staged replacement has authority")
	}
	mustActivate(t, s, r)
	if _, e = s.Authenticate(i.Credential); e == nil {
		t.Fatal("old credential retained authority")
	}
	if _, e = s.Cookie(cookie); e == nil {
		t.Fatal("old browser session retained authority")
	}
	if _, _, e = s.NewSession(p); e == nil {
		t.Fatal("login rotation race allowed stale cookie")
	}
	mustActivate(t, s, r) // uncertain-response retry is safe and does not extend expiry.
	fresh, e := s.Authenticate(r.Credential)
	if e != nil {
		t.Fatal(e)
	}
	c, age, e := s.NewSession(fresh)
	if e != nil || age > 120 {
		t.Fatal(e, age)
	}
	if _, e = s.DB.Exec("UPDATE identity_lifecycle SET expires_at=? WHERE name='dev'", time.Now().Unix()-1); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Authenticate(r.Credential); e == nil {
		t.Fatal("expired credential authenticated")
	}
	if _, e = s.Cookie(c); e == nil {
		t.Fatal("cookie outlived credential expiry")
	}
}
func TestCredentialRecoveryRevokeAndIssueSupersession(t *testing.T) {
	s := testStore(t)
	i := mustIssue(t, s, "dev", "auditor", "onboard", 60)
	mustActivate(t, s, i)
	a := mustIssue(t, s, "dev", "", "rotate", 60)
	b := mustIssue(t, s, "dev", "", "rotate", 60)
	mustActivate(t, s, a)
	if _, e := s.ActivateCredential(b.ID, b.Credential); e == nil {
		t.Fatal("concurrent stale issue activated")
	}
	if e := s.RevokeCredential("dev", "dev"); e == nil {
		t.Fatal("self revoke allowed")
	}
	if e := s.RevokeCredential("dev", "admin"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Authenticate(a.Credential); e == nil {
		t.Fatal("revoked credential authenticated")
	}
	if _, e := s.ActivateCredential(a.ID, a.Credential); e == nil {
		t.Fatal("activation replay undid revocation")
	}
	r := mustIssue(t, s, "dev", "", "recover", 60)
	mustActivate(t, s, r)
	p, e := s.Authenticate(r.Credential)
	if e != nil || p.Role != "auditor" {
		t.Fatal(p, e)
	}
	stale := mustIssue(t, s, "dev", "", "rotate", 60)
	if _, e = s.DB.Exec("UPDATE credential_issues SET activate_by=0 WHERE id=?", stale.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ActivateCredential(stale.ID, stale.Credential); e == nil {
		t.Fatal("expired issue activated")
	}
	for _, ttl := range []int64{-1, maxCredentialTTL + 1} {
		if _, e = s.IssueCredential("x", "operator", ttl, "onboard"); e == nil {
			t.Fatal("invalid ttl")
		}
	}
}
func TestCredentialMigrationPreservesLegacyAccess(t *testing.T) {
	dir := t.TempDir()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec("INSERT INTO identities VALUES('existing','operator',?)", Hash("old")); e != nil {
		t.Fatal(e)
	}
	s.DB.Close()
	s, e = Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	if _, e = s.Authenticate("old"); e != nil {
		t.Fatal(e)
	}
	m, e := s.CredentialMetadata("existing")
	if e != nil || m.ExpiresAt != nil || m.Status != "legacy (no expiry)" {
		t.Fatal(m, e)
	}
}
func TestOnboardingAndOfflineRecovery(t *testing.T) {
	s := testStore(t)
	bootstrap, e := os.ReadFile(filepath.Join(s.Dir, "bootstrap-admin.key"))
	if e != nil {
		t.Fatal(e)
	}
	admin, e := s.Authenticate(strings.TrimSpace(string(bootstrap)))
	if e != nil {
		t.Fatal(e)
	}
	if e = s.CompleteOnboarding(admin, true); e == nil {
		t.Fatal("bootstrap retired itself")
	}
	i := mustIssue(t, s, "owner", "administrator", "onboard", 3600)
	mustActivate(t, s, i)
	owner, e := s.Authenticate(i.Credential)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.CompleteOnboarding(owner, true); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Authenticate(strings.TrimSpace(string(bootstrap))); e == nil {
		t.Fatal("retired bootstrap authenticated")
	}
	lock, e := LockData(s.Dir)
	if e != nil {
		t.Fatal(e)
	}
	output := filepath.Join(t.TempDir(), "recovered.key")
	if _, e = RecoverManagement(s.Dir, "owner", output, 60); e == nil {
		t.Fatal("offline recovery bypassed running service lock")
	}
	lock.Close()
	if _, e = RecoverManagement(s.Dir, "owner", output, 60); e != nil {
		t.Fatal(e)
	}
	secret, e := os.ReadFile(output)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Authenticate(i.Credential); e == nil {
		t.Fatal("old administrator credential survived recovery")
	}
	if _, e = s.Authenticate(strings.TrimSpace(string(secret))); e != nil {
		t.Fatal(e)
	}
	if _, e = RecoverManagement(s.Dir, "owner", output, 60); e == nil {
		t.Fatal("recovery overwrote saved file")
	}
}
func TestCredentialHTTPAuthorizationAuditAndActivation(t *testing.T) {
	s := testStore(t)
	i := mustIssue(t, s, "reviewer", "auditor", "onboard", 3600)
	mustActivate(t, s, i)
	adminBytes, _ := os.ReadFile(filepath.Join(s.Dir, "bootstrap-admin.key"))
	admin := strings.TrimSpace(string(adminBytes))
	api := (&Server{Store: s, Gateway: &Gateway{}}).Handler()
	call := func(secret, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		return w
	}
	for _, path := range []string{"/api/v1/credentials/issues", "/api/v1/identities/reviewer/credentials/recover", "/api/v1/identities/admin/credentials/revoke", "/api/v1/onboarding/complete"} {
		if w := call(i.Credential, "POST", path, `{}`); w.Code != 403 {
			t.Fatal(path, w.Code)
		}
	}
	w := call(admin, "POST", "/api/v1/credentials/issues", `{"name":"new","role":"operator","ttl_seconds":300}`)
	if w.Code != 201 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Body.String())
	}
	var issue CredentialIssue
	if e := json.Unmarshal(w.Body.Bytes(), &issue); e != nil {
		t.Fatal(e)
	}
	if w = call(issue.Credential, "GET", "/api/v1/me", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	_, e := s.DB.Exec(`CREATE TRIGGER block_completion BEFORE UPDATE ON audit WHEN NEW.status='completed' BEGIN SELECT RAISE(FAIL,'audit completion unavailable'); END`)
	if e != nil {
		t.Fatal(e)
	}
	w = call(issue.Credential, "POST", "/api/v1/credentials/activate", `{"issue_id":"`+issue.ID+`"}`)
	if w.Code != 503 {
		t.Fatal("uncertain activation did not report audit failure", w.Code)
	}
	activated, e := s.CredentialMetadata(issue.Name)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec("DROP TRIGGER block_completion"); e != nil {
		t.Fatal(e)
	}
	w = call(issue.Credential, "POST", "/api/v1/credentials/activate", `{"issue_id":"`+issue.ID+`"}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = call(issue.Credential, "GET", "/api/v1/me", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	resumed, e := s.CredentialMetadata(issue.Name)
	if e != nil || *activated.ExpiresAt != *resumed.ExpiresAt {
		t.Fatal("retry changed expiry", e)
	}
	events, e := s.Events(1000)
	if e != nil {
		t.Fatal(e)
	}
	encoded, _ := json.Marshal(events)
	if strings.Contains(string(encoded), issue.Credential) || strings.Contains(string(encoded), issue.ID) {
		t.Fatal("secret activation input leaked into audit")
	}
	_, _ = s.DB.Exec("DROP TABLE audit")
	w = call(issue.Credential, "POST", "/api/v1/credentials/rotate", `{}`)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}

func TestAtomicBootstrapResumesPrivateFile(t *testing.T) {
	s, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	_, e = s.DB.Exec(`CREATE TRIGGER fail_first_bootstrap BEFORE INSERT ON identities BEGIN SELECT RAISE(FAIL,'simulated store failure'); END`)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Bootstrap(); e == nil {
		t.Fatal("bootstrap ignored database failure")
	}
	saved, e := os.ReadFile(filepath.Join(s.Dir, "bootstrap-admin.key"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec("DROP TRIGGER fail_first_bootstrap"); e != nil {
		t.Fatal(e)
	}
	if e = s.Bootstrap(); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Authenticate(strings.TrimSpace(string(saved))); e != nil {
		t.Fatal("saved bootstrap was replaced", e)
	}
	m, e := s.CredentialMetadata("admin")
	if e != nil || !m.Bootstrap || m.Status != "active" || *m.ExpiresAt-*m.ActivatedAt != 86400 {
		t.Fatal(m, e)
	}
}
