package control

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/auditwitness"
	"example.com/soft-hsm/internal/privatefile"
)

type witnessFixture struct {
	config      auditlog.Config
	witness     *auditwitness.Server
	unavailable atomic.Bool
	lostAck     atomic.Bool
	readOnly    atomic.Bool
	web         *httptest.Server
	observer    auditlog.Config
}

func newWitnessFixture(t *testing.T) *witnessFixture {
	t.Helper()
	public, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	writer, e := RandomSecret()
	if e != nil {
		t.Fatal(e)
	}
	reader, e := RandomSecret()
	if e != nil {
		t.Fatal(e)
	}
	stream := auditlog.Digest([]byte(t.Name()))
	directory := t.TempDir()
	witness, e := auditwitness.Open(directory, stream, key, writer, reader)
	if e != nil {
		t.Fatal(e)
	}
	f := &witnessFixture{witness: witness}
	handler := witness.Handler()
	readOnlyHandler := witness.ObserverOnlyHandler()
	f.web = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.readOnly.Load() {
			readOnlyHandler.ServeHTTP(w, r)
			return
		}
		if f.unavailable.Load() {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/v1/commit" && f.lostAck.Swap(false) {
			record := httptest.NewRecorder()
			handler.ServeHTTP(record, r)
			w.WriteHeader(503)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	cert := filepath.Join(directory, "ca.pem")
	if e = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.web.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	writerFile, readerFile := filepath.Join(directory, "writer.key"), filepath.Join(directory, "reader.key")
	if e = privatefile.Write(writerFile, []byte(writer)); e != nil {
		t.Fatal(e)
	}
	if e = privatefile.Write(readerFile, []byte(reader)); e != nil {
		t.Fatal(e)
	}
	f.config = auditlog.Config{URL: f.web.URL, Stream: stream, PublicKey: hex.EncodeToString(public), CredentialFile: writerFile, CAFile: cert, TimeoutMS: 1000}
	f.observer = f.config
	f.observer.CredentialFile = readerFile
	t.Cleanup(func() { f.web.Close(); witness.DB.Close() })
	return f
}
func witnessedStore(t *testing.T, f *witnessFixture) *Store {
	t.Helper()
	s, e := OpenWithAudit(t.TempDir(), &f.config)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.DB.Close() })
	return s
}
func auditedOperation(t *testing.T, s *Store) int64 {
	t.Helper()
	id, e := s.Intent("application:fixture", "C_Sign", "fixture-token", 0x1041)
	if e != nil {
		t.Fatal(e)
	}
	executed := true
	if e = s.CompleteExecution(id, "completed", 0, "", &executed); e != nil {
		t.Fatal(e)
	}
	return id
}
func verifyWitnessedExport(t *testing.T, s *Store, f *witnessFixture) {
	t.Helper()
	var b bytes.Buffer
	if e := s.ExportAuditTrail(&b); e != nil {
		t.Fatal(e)
	}
	client, e := auditlog.NewClient(f.observer)
	if e != nil {
		t.Fatal(e)
	}
	head, e := client.Head()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = auditlog.VerifyExport(&b, head); e != nil {
		t.Fatal(e)
	}
}

func TestWitnessedAuditIndependentVerificationAndConcurrency(t *testing.T) {
	f := newWitnessFixture(t)
	s := witnessedStore(t, f)
	var wait sync.WaitGroup
	errors := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			id, e := s.Intent("application:test", "C_Sign", "token", 0x1041)
			if e == nil {
				e = s.Complete(id, "completed", 0, "")
			}
			errors <- e
		}()
	}
	wait.Wait()
	close(errors)
	for e := range errors {
		if e != nil {
			t.Fatal(e)
		}
	}
	verifyWitnessedExport(t, s, f)
	if status := s.AuditIntegrity(); status["integrity"] != "verified" || status["through_sequence"] != int64(24) {
		t.Fatal(status)
	}
	if _, e := Open(s.Dir); e == nil {
		t.Fatal("witnessed store silently downgraded")
	}
	wrong := f.config
	wrong.Stream = auditlog.Digest([]byte("another stream"))
	if _, e := OpenWithAudit(s.Dir, &wrong); e == nil {
		t.Fatal("stream identity changed")
	}
}
func TestWitnessedAuditTamperingAndRollback(t *testing.T) {
	cases := map[string]func(*Store){
		"projection":    func(s *Store) { s.DB.Exec("UPDATE audit SET reason='modified' WHERE id=1") },
		"event omitted": func(s *Store) { s.DB.Exec("DELETE FROM audit WHERE id=1") },
		"journal": func(s *Store) {
			s.DB.Exec("UPDATE audit_trail SET record=replace(record,'application:fixture','application:changed') WHERE sequence=1")
		},
		"omission": func(s *Store) { s.DB.Exec("DELETE FROM audit_trail WHERE sequence=2") },
		"truncation": func(s *Store) {
			s.DB.Exec("DELETE FROM audit_trail WHERE sequence>2")
			s.DB.Exec("DELETE FROM audit WHERE id>1")
			s.DB.Exec("UPDATE audit_trail_identity SET acknowledged=2")
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWitnessFixture(t)
			s := witnessedStore(t, f)
			auditedOperation(t, s)
			auditedOperation(t, s)
			tamper(s)
			status := s.AuditIntegrity()
			if status["integrity"] == "verified" {
				t.Fatal("tampering reported verified")
			}
			s.DB.Close()
			if recovered, e := OpenWithAudit(s.Dir, &f.config); e == nil {
				recovered.DB.Close()
				t.Fatal("tampered store restarted")
			}
		})
	}
	t.Run("stale restored snapshot", func(t *testing.T) {
		f := newWitnessFixture(t)
		s := witnessedStore(t, f)
		auditedOperation(t, s)
		snapshot := filepath.Join(t.TempDir(), "management.sqlite")
		if _, e := s.DB.Exec("VACUUM INTO ?", snapshot); e != nil {
			t.Fatal(e)
		}
		auditedOperation(t, s)
		if recovered, e := OpenWithAudit(filepath.Dir(snapshot), &f.config); e == nil {
			recovered.DB.Close()
			t.Fatal("stale restored snapshot admitted")
		}
	})
}
func TestWitnessedAuditUnresolvedAndLostAcknowledgement(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmtBool(lost), func(t *testing.T) {
			f := newWitnessFixture(t)
			s := witnessedStore(t, f)
			f.lostAck.Store(lost)
			id, e := s.Intent("application:test", "C_Sign", "token", 0x1041)
			if lost && e == nil || !lost && e != nil {
				t.Fatal("unexpected intent acknowledgement", e)
			}
			if id == 0 {
				if e = s.DB.QueryRow("SELECT MAX(id) FROM audit").Scan(&id); e != nil {
					t.Fatal(e)
				}
			}
			s.DB.Close()
			recovered, e := OpenWithAudit(s.Dir, &f.config)
			if e != nil {
				t.Fatal(e)
			}
			defer recovered.DB.Close()
			events, e := recovered.Events(10)
			if e != nil || len(events) != 1 || events[0].Status != "unresolved" || events[0].Executed != nil {
				t.Fatal("interrupted operation outcome changed", e)
			}
			verifyWitnessedExport(t, recovered, f)
		})
	}
}
func fmtBool(value bool) string {
	if value {
		return "lost-ack"
	}
	return "interrupted"
}
func TestWitnessedAuditOutageCompletionAndCleanup(t *testing.T) {
	f := newWitnessFixture(t)
	s := witnessedStore(t, f)
	id, e := s.Intent("application:test", "C_Sign", "token", 0x1041)
	if e != nil {
		t.Fatal(e)
	}
	f.unavailable.Store(true)
	executed := true
	if e = s.CompleteExecution(id, "completed", 0, "", &executed); e == nil {
		t.Fatal("completion released without witness")
	}
	event, e := readAuditEvent(s.DB, id, false)
	if e != nil || event.Status != "completed" || event.Executed == nil || !*event.Executed {
		t.Fatal("actual execution outcome lost")
	}
	if _, e = s.Intent("application:test", "C_Sign", "token", 0x1041); e == nil {
		t.Fatal("critical admission succeeded during outage")
	}
	if _, e = s.witnessedIntentMode("application:test", "C_Sign", "token", 0x1041, true); e == nil {
		t.Fatal("crypto obtained cleanup exception")
	}
	cleanup, e := s.witnessedIntentMode("application:test", "C_CloseSession", "token", 0, true)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.witnessedCompletionMode(cleanup, "completed", 0, "", nil, true); e != nil {
		t.Fatal(e)
	}
	status := s.AuditIntegrity()
	if status["integrity"] != "unverified" {
		t.Fatal(status)
	}
	f.unavailable.Store(false)
	if s.AuditIntegrity()["integrity"] != "verified" {
		t.Fatal("deferred audit did not synchronize")
	}
	verifyWitnessedExport(t, s, f)
}
func TestWitnessAuditHTTPObserverBoundaryAndOutage(t *testing.T) {
	f := newWitnessFixture(t)
	s := witnessedStore(t, f)
	auditedOperation(t, s)
	admin, _ := s.CreateIdentity("admin-fixture", "administrator", 3600)
	auditor, _ := s.CreateIdentity("auditor-fixture", "auditor", 3600)
	operator, _ := s.CreateIdentity("operator-fixture", "operator", 3600)
	server := &Server{Store: s, Gateway: &Gateway{}}
	handler := server.Handler()
	request := func(secret, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, secret := range []string{admin, auditor} {
		if w := request(secret, "/api/v1/audit/export"); w.Code != 200 {
			t.Fatal(w.Code)
		}
		if w := request(secret, "/api/v1/audit/integrity"); w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
	if w := request(operator, "/api/v1/audit/export"); w.Code != 403 {
		t.Fatal("operator read unrestricted evidence", w.Code)
	}
	if w := request("invalid", "/api/v1/audit/export"); w.Code != 401 {
		t.Fatal(w.Code)
	}
	f.unavailable.Store(true)
	w := request(auditor, "/api/v1/audit/integrity")
	var status map[string]any
	json.Unmarshal(w.Body.Bytes(), &status)
	if w.Code != 200 || status["integrity"] != "unverified" {
		t.Fatal("outage diagnostic unavailable")
	}
	if w = request(auditor, "/api/v1/audit/export"); w.Code != 200 {
		t.Fatal("outage export unavailable")
	}
	r := httptest.NewRequest("PUT", "/api/v1/policy", strings.NewReader(`{"pin_limit":1,"allow_import":true,"mechanisms":[1]}`))
	r.Header.Set("Authorization", "Bearer "+admin)
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 503 || s.Policy.PINLimit != 5 || s.Policy.AllowImport {
		t.Fatal("management mutation bypassed witness outage")
	}
}

func TestWitnessClientRequiresTLSCertificateTrustAndCorrectPin(t *testing.T) {
	fixture := newWitnessFixture(t)
	wrongTrust := fixture.config
	wrongTrust.CAFile = ""
	client, e := auditlog.NewClient(wrongTrust)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = client.Head(); e == nil {
		t.Fatal("untrusted TLS certificate accepted")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	wrongPin := fixture.config
	wrongPin.PublicKey = hex.EncodeToString(other)
	client, e = auditlog.NewClient(wrongPin)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = client.Head(); e == nil {
		t.Fatal("wrong witness public key accepted")
	}
}

type pausedAuditWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (writer *pausedAuditWriter) Write(value []byte) (int, error) {
	writer.once.Do(func() { close(writer.entered); <-writer.release })
	return len(value), nil
}
func TestAuditExportDoesNotBlockAdmissionAndChecksAuthority(t *testing.T) {
	fixture := newWitnessFixture(t)
	store := witnessedStore(t, fixture)
	auditedOperation(t, store)
	writer := &pausedAuditWriter{entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- store.ExportAuditTrail(writer) }()
	select {
	case <-writer.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("export did not begin")
	}
	admitted := make(chan error, 1)
	go func() { _, e := store.Intent("application:other", "C_Sign", "token", 0x1041); admitted <- e }()
	select {
	case e := <-admitted:
		if e != nil {
			close(writer.release)
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		close(writer.release)
		t.Fatal("slow export blocked cryptographic admission")
	}
	close(writer.release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	through, e := store.auditExportBoundary()
	if e != nil {
		t.Fatal(e)
	}
	var output bytes.Buffer
	if e = store.writeAuditSnapshot(&output, through, func() bool { return false }); e == nil || output.Len() != 0 {
		t.Fatal("revoked observer received another export batch")
	}
}

func TestWitnessedOfflineCredentialRecoveryRequiresOriginalWitness(t *testing.T) {
	fixture := newWitnessFixture(t)
	store := witnessedStore(t, fixture)
	original, e := store.CreateIdentity("individual-admin", "administrator", 3600)
	if e != nil {
		t.Fatal(e)
	}
	auditedOperation(t, store)
	store.DB.Close()
	output := filepath.Join(t.TempDir(), "recovered.key")
	if _, e = RecoverManagement(store.Dir, "individual-admin", output, 3600); e == nil {
		t.Fatal("offline recovery downgraded witness-bound audit")
	}
	if _, e = RecoverManagementWithAudit(store.Dir, "individual-admin", output, 3600, &fixture.config); e != nil {
		t.Fatal(e)
	}
	recovered, e := OpenWithAudit(store.Dir, &fixture.config)
	if e != nil {
		t.Fatal(e)
	}
	defer recovered.DB.Close()
	if _, e = recovered.Authenticate(original); e == nil {
		t.Fatal("old credential survived recovery")
	}
	secret, e := privatefile.Read(output)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = recovered.Authenticate(strings.TrimSpace(string(secret))); e != nil {
		t.Fatal("recovered access failed")
	}
	verifyWitnessedExport(t, recovered, fixture)
}

func TestAuditRecordPagingBoundsAndObserverAuthority(t *testing.T) {
	f := newWitnessFixture(t)
	s := witnessedStore(t, f)
	admin, _ := s.CreateIdentity("page-admin", "administrator", 3600)
	auditor, _ := s.CreateIdentity("page-auditor", "auditor", 3600)
	operator, _ := s.CreateIdentity("page-operator", "operator", 3600)
	for range 70 {
		auditedOperation(t, s)
	}
	server := &Server{Store: s, Gateway: &Gateway{}}
	handler := server.Handler()
	request := func(secret, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, r)
		return out
	}
	head, e := s.auditClient.Head()
	if e != nil {
		t.Fatal(e)
	}
	path := "/api/v1/audit/records?after=0&through=" + strconv.FormatInt(head.Sequence, 10)
	for _, secret := range []string{admin, auditor} {
		out := request(secret, path)
		var page auditlog.Page
		if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &page) != nil || len(page.Records) != auditlog.PageSize || page.Next != auditlog.PageSize || page.Through != head.Sequence {
			t.Fatal("bounded page failed", out.Code)
		}
	}
	if request(operator, path).Code != 403 || request("invalid", path).Code != 401 {
		t.Fatal("observer authority bypass")
	}
	for _, query := range []string{"", "?after=-1&through=1", "?after=2&through=1", "?after=0&through=999999", "?after=0&after=1&through=1", "?after=0&through=1&extra=1"} {
		out := request(auditor, "/api/v1/audit/records"+query)
		if out.Code != 400 && out.Code != 409 {
			t.Fatal("bad bounds accepted", query, out.Code)
		}
	}
	f.unavailable.Store(true)
	out := request(auditor, path)
	if out.Code != 200 {
		t.Fatal("outage observation unavailable", out.Code)
	}
	page, e := s.auditPage(head.Sequence, head.Sequence)
	if e != nil || len(page.Records) != 0 {
		t.Fatal("idle range", e)
	}
}
