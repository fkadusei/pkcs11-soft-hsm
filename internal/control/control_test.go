package control

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"filippo.io/age"
	"github.com/miekg/pkcs11"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	s, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.DB.Close() })
	if e = s.Bootstrap(); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestPersistentLockoutAndUnresolvedAudit(t *testing.T) {
	dir := t.TempDir()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec("INSERT INTO lockouts VALUES('serial',1,5)"); e != nil {
		t.Fatal(e)
	}
	id, e := s.Intent("app:1", "C_Sign", "serial", 0x40)
	if e != nil {
		t.Fatal(e)
	}
	s.DB.Close()
	s, e = Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	rv, _ := s.decide(Call{Function: "C_Login", Token: "serial", PID: 1, Caller: "application", UserType: 1, Mechanism: 9007199254740991})
	if rv != pkcs11.CKR_PIN_LOCKED {
		t.Fatalf("lockout lost on restart: %#x", rv)
	}
	var status string
	if e = s.DB.QueryRow("SELECT status FROM audit WHERE id=?", id).Scan(&status); e != nil || status != "unresolved" {
		t.Fatalf("interrupted call not unresolved: %v %s", e, status)
	}
}
func TestAdministrativeIsolation(t *testing.T) {
	s := testStore(t)
	for _, c := range []Call{{Function: "C_InitToken"}, {Function: "C_InitPIN"}, {Function: "C_Login", UserType: 0}} {
		c.PID = 1
		c.Caller = "application"
		c.Mechanism = 9007199254740991
		rv, _ := s.decide(c)
		if rv != pkcs11.CKR_ACTION_PROHIBITED {
			t.Fatalf("application allowed SO function %s: %#x", c.Function, rv)
		}
	}
	s.Faults.AuditUnavailable = true
	rv, _ := s.decide(Call{Function: "C_Sign", PID: 1, Caller: "application", Mechanism: 9007199254740991})
	if rv != pkcs11.CKR_DEVICE_ERROR {
		t.Fatal("audit outage did not block call")
	}
}
func TestHTTPRolesAndCSRF(t *testing.T) {
	s := testStore(t)
	for _, p := range []Principal{{Name: "reviewer", Role: "auditor"}, {Name: "dev", Role: "operator"}} {
		if _, e := s.DB.Exec("INSERT INTO identities VALUES(?,?,?)", p.Name, p.Role, Hash(p.Name)); e != nil {
			t.Fatal(e)
		}
	}
	api := (&Server{Store: s, Gateway: &Gateway{}}).Handler()
	for _, c := range []struct {
		role, method, path, body string
		status                   int
	}{
		{"reviewer", "GET", "/api/v1/policy", "", 200},
		{"reviewer", "PUT", "/api/v1/policy", `{}`, 403},
		{"reviewer", "POST", "/api/v1/tokens/a/keys", `{}`, 403},
		{"dev", "POST", "/api/v1/tokens", `{}`, 403},
		{"dev", "POST", "/api/v1/identities", `{}`, 403},
		{"bad", "GET", "/api/v1/audit", "", 401},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set("Authorization", "Bearer "+c.role)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != c.status {
			t.Errorf("%s %s role %s: status %d want %d", c.method, c.path, c.role, w.Code, c.status)
		}
	}
	_, e := s.DB.Exec("INSERT INTO cookies VALUES(?,?,strftime('%s','now')+300)", Hash("cookie"), "dev")
	if e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/labs/signing", nil)
	req.AddCookie(&http.Cookie{Name: "hsm_session", Value: "cookie"})
	req.Header.Set("Origin", "http://attacker.example")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("cross-origin cookie write accepted")
	}
	events, e := s.Events(30)
	if e != nil {
		t.Fatal(e)
	}
	for _, event := range events {
		if strings.Contains(event.Actor, "cookie") || event.Status == "intent" {
			t.Fatal("secret or unresolved ordinary management request in audit")
		}
	}
}
func TestBackupRoundTripAndCorruption(t *testing.T) {
	s := testStore(t)
	tokens := filepath.Join(s.Dir, "live", "tokens")
	if e := os.MkdirAll(filepath.Join(tokens, "serial"), 0700); e != nil {
		t.Fatal(e)
	}
	content := []byte("engine-owned encrypted object bytes")
	if e := os.WriteFile(filepath.Join(tokens, "serial", "object"), content, 0600); e != nil {
		t.Fatal(e)
	}
	key, e := age.GenerateX25519Identity()
	if e != nil {
		t.Fatal(e)
	}
	encrypted, e := s.Backup(tokens, key.Recipient().String())
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(encrypted, content) || bytes.Contains(encrypted, []byte("bootstrap-admin")) {
		t.Fatal("backup exposed plaintext or identity material")
	}
	stage, manifest, e := StageRestore(s.Dir, encrypted, key.String())
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(stage)
	restored, e := os.ReadFile(filepath.Join(stage, "tokens", "serial", "object"))
	if e != nil || !bytes.Equal(restored, content) || manifest.Format != 1 {
		t.Fatal("backup round trip failed")
	}
	encrypted[len(encrypted)-1] ^= 1
	if _, _, e = StageRestore(s.Dir, encrypted, key.String()); e == nil {
		t.Fatal("corrupted backup accepted")
	}
	wrong, _ := age.GenerateX25519Identity()
	encrypted, _ = s.Backup(tokens, key.Recipient().String())
	if _, _, e = StageRestore(s.Dir, encrypted, wrong.String()); e == nil {
		t.Fatal("wrong recovery key accepted")
	}
}
func TestRestoreRejectsTraversalLinksAndDuplicates(t *testing.T) {
	s := testStore(t)
	key, _ := age.GenerateX25519Identity()
	for _, headers := range [][]*tar.Header{
		{{Name: "tokens/../escape", Mode: 0600, Size: 1, Typeflag: tar.TypeReg}},
		{{Name: "tokens/a/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}},
		{{Name: "tokens/a/object", Mode: 0600, Size: 1}, {Name: "tokens/a/object", Mode: 0600, Size: 1}},
		{{Name: "/absolute", Mode: 0600, Size: 1}},
	} {
		var plain, encrypted bytes.Buffer
		tw := tar.NewWriter(&plain)
		m, _ := json.Marshal(Manifest{Format: 1, Engine: "SoftHSM 2.7.0", Policy: DefaultPolicy()})
		_ = tw.WriteHeader(&tar.Header{Name: "manifest.json", Size: int64(len(m)), Mode: 0600})
		_, _ = tw.Write(m)
		for _, h := range headers {
			_ = tw.WriteHeader(h)
			if h.Size > 0 {
				_, _ = tw.Write([]byte("x"))
			}
		}
		_ = tw.Close()
		w, _ := age.Encrypt(&encrypted, key.Recipient())
		_, _ = io.Copy(w, &plain)
		_ = w.Close()
		if _, _, e := StageRestore(s.Dir, encrypted.Bytes(), key.String()); e == nil {
			t.Fatalf("unsafe archive accepted: %s", headers[0].Name)
		}
	}
}
