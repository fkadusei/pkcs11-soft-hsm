package control

import (
	"encoding/base64"
	"encoding/json"
	"filippo.io/age"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestPartitionAdmissionAndPersistentBinding(t *testing.T) {
	s := testStore(t)
	p, err := NewPartitionRuntime(s, "alpha", "/run/gateway", "/module", []string{"signer"})
	if err != nil {
		t.Fatal(err)
	}
	other, e := NewPartitionRuntime(testStore(t), "alpha", "/run/gateway", "/module", []string{"signer"})
	if e != nil || other.UID == p.UID {
		t.Fatal("partition identity must distinguish stores with the same friendly name", e)
	}
	_ = p.Start()
	p.now = func() time.Time { return time.Unix(100, 0) }
	p.group = func(pid int) (int, error) { return pid, nil }
	secret := strings.Repeat("a", 64)
	w := &applicationWorker{grant: ApplicationGrant{Name: "signer", Generation: "generation", ExpiresAt: 200}, secret: secret, cmd: &exec.Cmd{Process: &os.Process{Pid: 42}}, done: make(chan struct{})}
	binding := testAssignment(t, s, p, "signer")
	p.workers["signer"] = w
	if _, err = s.DB.Exec("INSERT INTO application_grants VALUES('signer','generation',200,'active')"); err != nil {
		t.Fatal(err)
	}
	testBinding(t, s, "signer", binding)
	good := Call{Function: "C_SignFinal", Caller: "application", Partition: "alpha", Application: "signer", Admission: secret, PID: 42}
	if !p.authorize(good) {
		t.Fatal("registered worker denied")
	}
	for _, change := range []func(*Call){func(c *Call) { c.Partition = "beta" }, func(c *Call) { c.Application = "unknown" }, func(c *Call) { c.Admission = strings.Repeat("b", 64) }, func(c *Call) { c.PID = 43 }, func(c *Call) { c.Caller = "management" }} {
		c := good
		change(&c)
		if p.authorize(c) {
			t.Fatalf("forged authority accepted: caller=%s", c.Caller)
		}
	}
	// Old nonce cannot authorize a reused PID after a registration generation change.
	_, _ = s.DB.Exec("UPDATE application_grants SET generation='replacement'")
	if p.authorize(good) {
		t.Fatal("stale registration accepted")
	}
	_, _ = s.DB.Exec("UPDATE application_grants SET generation='generation', state='revoked'")
	if p.authorize(good) {
		t.Fatal("revocation ignored")
	}
	_, _ = s.DB.Exec("UPDATE application_grants SET state='active'")
	p.now = func() time.Time { return time.Unix(200, 0) }
	if p.authorize(good) {
		t.Fatal("expiry boundary accepted")
	}
	p.now = func() time.Time { return time.Unix(100, 0) }
	close(w.done)
	if p.authorize(good) {
		t.Fatal("exited worker accepted")
	}
	if _, err = NewPartitionRuntime(s, "beta", "/run/gateway", "/module", []string{"signer"}); err == nil {
		t.Fatal("store relabel accepted")
	}
	p2, err := NewPartitionRuntime(s, "alpha", "/run/gateway", "/module", []string{"signer"})
	if err != nil {
		t.Fatal(err)
	}
	if p2.UID != p.UID {
		t.Fatal("persistent partition identity changed")
	}
	_ = p2.Start()
	if p2.authorize(good) {
		t.Fatal("registration survived restart")
	}
	var state string
	_ = s.DB.QueryRow("SELECT state FROM application_grants WHERE name='signer'").Scan(&state)
	if state != "revoked" {
		t.Fatal("restart did not persist revocation")
	}
	s.DB.Close()
	if p2.authorize(good) {
		t.Fatal("registry outage accepted")
	}
}
func TestPartitionRoutesAndSecretExclusion(t *testing.T) {
	s := testStore(t)
	runtime, err := NewPartitionRuntime(s, "alpha", "/run/gateway", "/module", []string{"signer"})
	if err != nil {
		t.Fatal(err)
	}
	_ = runtime.Start()
	server := &Server{Store: s, Gateway: &Gateway{Partition: runtime}}
	operator, _ := s.CreateIdentity("operator", "operator", 3600)
	admin, _ := s.CreateIdentity("administrator", "administrator", 3600)
	call := func(secret, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w
	}
	if w := call(operator, "POST", "/api/v1/applications", `{"name":"signer","ttl_seconds":60}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call(admin, "POST", "/api/v1/applications", `{"name":"../other","ttl_seconds":60}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call(admin, "GET", "/api/v1/applications", ""); w.Code != 200 || strings.Contains(w.Body.String(), runtime.management) {
		t.Fatal("metadata response", w.Code)
	}
	raw, _ := json.Marshal(runtime)
	if strings.Contains(string(raw), runtime.management) {
		t.Fatal("serialized admission secret")
	}
	// The default mode does not silently admit experimental routes.
	legacy := &Server{Store: testStore(t), Gateway: &Gateway{}}
	request := httptest.NewRequest("GET", "/api/v1/applications", nil)
	w := httptest.NewRecorder()
	legacy.Handler().ServeHTTP(w, request)
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
}

func TestPartitionRestoreRejectsSameNameDifferentAuthority(t *testing.T) {
	source := testStore(t)
	target := testStore(t)
	a, err := NewPartitionRuntime(source, "alpha", "/run/gateway", "/module", []string{"signer"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewPartitionRuntime(target, "alpha", "/run/gateway", "/module", []string{"signer"})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	archive, err := source.Backup(t.TempDir(), identity.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	stage, manifest, err := StageRestore(t.TempDir(), archive, identity.String())
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(stage)
	if manifest.Partition != a.UID || manifest.Partition == b.UID {
		t.Fatal("archive scope must use immutable identity")
	}
	secret, err := target.CreateIdentity("partition-admin", "administrator", 3600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.SetMember("partition-admin", 3600); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"archive": base64.StdEncoding.EncodeToString(archive), "identity": identity.String(), "confirm": "RESTORE"})
	req := httptest.NewRequest("POST", "/api/v1/restores", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)
	server := &Server{Store: target, Gateway: &Gateway{Partition: b}, TokenDir: t.TempDir()}
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, req)
	if response.Code != 422 || !strings.Contains(response.Body.String(), "partition does not match") {
		t.Fatal(response.Code, response.Body.String())
	}
}
