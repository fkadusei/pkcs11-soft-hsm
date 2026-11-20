package control

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type scannerFixture struct {
	witness *witnessFixture
	store   *Store
	server  *Server
	runtime *ScannerRuntime
	config  ScannerConfig
	ca      *x509.Certificate
	caKey   *ecdsa.PrivateKey
	client  tls.Certificate
	leaf    *x509.Certificate
	url     string
}

func scannerCertificate(t *testing.T, ca *x509.Certificate, signer *ecdsa.PrivateKey, server bool) (tls.Certificate, *x509.Certificate, []byte, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	usage := x509.ExtKeyUsageClientAuth
	if server {
		usage = x509.ExtKeyUsageServerAuth
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "synthetic-scanner"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: []string{"scanner"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, e := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, signer)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, e := tls.X509KeyPair(certPEM, keyPEM)
	if e != nil {
		t.Fatal(e)
	}
	leaf, _ := x509.ParseCertificate(der)
	return pair, leaf, certPEM, keyPEM
}
func newScannerFixture(t *testing.T) *scannerFixture {
	t.Helper()
	w := newWitnessFixture(t)
	store := witnessedStore(t, w)
	f := &scannerFixture{store: store, witness: w}
	f.server = &Server{Store: store, Gateway: &Gateway{}}
	f.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture-client-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &f.caKey.PublicKey, f.caKey)
	if e != nil {
		t.Fatal(e)
	}
	f.ca, _ = x509.ParseCertificate(der)
	_, _, cert, key := scannerCertificate(t, f.ca, f.caKey, true)
	f.client, f.leaf, _, _ = scannerCertificate(t, f.ca, f.caKey, false)
	dir := t.TempDir()
	f.config = ScannerConfig{Listen: "127.0.0.1:0", CertificateFile: filepath.Join(dir, "server.crt"), PrivateKeyFile: filepath.Join(dir, "server.key"), ClientCAFile: filepath.Join(dir, "ca.pem"), ConnectionsPerMinute: 600, RequestsPerMinute: 600}
	os.WriteFile(f.config.CertificateFile, cert, 0600)
	os.WriteFile(f.config.PrivateKeyFile, key, 0600)
	os.WriteFile(f.config.ClientCAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	f.runtime, e = NewScannerRuntime(f.server, f.config)
	if e != nil {
		t.Fatal(e)
	}
	f.runtime.probe = func(w http.ResponseWriter, r *http.Request, p Principal) {
		respond(w, 200, map[string]string{"metadata": "public fixture report"})
	}
	listener, e := net.Listen("tcp", f.config.Listen)
	if e != nil {
		t.Fatal(e)
	}
	f.url = "https://" + listener.Addr().String()
	go f.runtime.Serve(listener)
	t.Cleanup(func() { f.runtime.Close() })
	return f
}
func (f *scannerFixture) http(pair *tls.Certificate) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(f.ca)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	if pair != nil {
		cfg.Certificates = []tls.Certificate{*pair}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, Proxy: nil}, Timeout: 10 * time.Second}
}
func (f *scannerFixture) issue(t *testing.T, name string, scopes []string, ttl int64) ScannerIssue {
	t.Helper()
	issue, e := f.store.IssueScanner(name, certificateDigest(f.leaf), scopes, ttl, true)
	if e != nil {
		t.Fatal(e)
	}
	return issue
}
func (f *scannerFixture) activate(t *testing.T, issue ScannerIssue) {
	t.Helper()
	if _, e := f.store.ActivateScanner(issue.Name, issue.ID, issue.Credential); e != nil {
		t.Fatal(e)
	}
}
func scannerRequest(t *testing.T, c *http.Client, url, secret, method, path, body string) (int, string) {
	t.Helper()
	r, e := http.NewRequest(method, url+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Authorization", "Bearer "+secret)
	response, e := c.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	b, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(b)
}
func TestScannerTLSStagingScopesAndManagementSeparation(t *testing.T) {
	f := newScannerFixture(t)
	issue := f.issue(t, "external-reader", []string{scannerProbeScope}, 3600)
	client := f.http(&f.client)
	if code, _ := scannerRequest(t, client, f.url, issue.Credential, "GET", "/api/v1/probe", ""); code != 401 {
		t.Fatal("pending credential worked", code)
	}
	f.activate(t, issue)
	if _, e := f.store.Authenticate(issue.Credential); e == nil {
		t.Fatal("scanner became management principal")
	}
	if code, body := scannerRequest(t, client, f.url, issue.Credential, "GET", "/api/v1/probe", ""); code != 200 || !strings.Contains(body, "public fixture report") {
		t.Fatal("probe failed", code)
	}
	for _, path := range []string{"/api/v1/status", "/api/v1/audit/export", "/api/v1/audit/records?after=0&through=1", "/api/v1/identities", "/", "/docs/", "/api/v1/%70robe"} {
		if code, _ := scannerRequest(t, client, f.url, issue.Credential, "GET", path, ""); code != 403 {
			t.Fatal("scope or route bypass", path, code)
		}
	}
	if code, _ := scannerRequest(t, client, f.url, issue.Credential, "POST", "/api/v1/probe", `{"pin":"never-log-this"}`); code != 403 {
		t.Fatal("private inventory allowed", code)
	}
	management, _ := f.store.CreateIdentity("local-admin", "administrator", 3600)
	if code, _ := scannerRequest(t, client, f.url, management, "GET", "/api/v1/probe", ""); code != 401 {
		t.Fatal("administrator credential accepted by scanner listener", code)
	}
	if _, e := f.http(nil).Get(f.url + "/api/v1/probe"); e == nil {
		t.Fatal("missing mTLS certificate accepted")
	}
	alternate, _, _, _ := scannerCertificate(t, f.ca, f.caKey, false)
	if code, _ := scannerRequest(t, f.http(&alternate), f.url, issue.Credential, "GET", "/api/v1/probe", ""); code != 401 {
		t.Fatal("wrong leaf binding accepted", code)
	}
	events, e := f.store.Events(250)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), issue.Credential) || strings.Contains(string(raw), "never-log-this") {
		t.Fatal("scanner input leaked into audit")
	}
	if !strings.Contains(string(raw), "scanner:") {
		t.Fatal("scanner attribution missing")
	}
}
func TestScannerRotationRevocationExpiryAndInflightDenial(t *testing.T) {
	f := newScannerFixture(t)
	issue := f.issue(t, "machine", []string{scannerProbeScope}, 3600)
	f.activate(t, issue)
	client := f.http(&f.client)
	next, e := f.store.IssueScanner("machine", certificateDigest(f.leaf), []string{scannerStatusScope}, 3600, false)
	if e != nil {
		t.Fatal(e)
	}
	if code, _ := scannerRequest(t, client, f.url, issue.Credential, "GET", "/api/v1/probe", ""); code != 200 {
		t.Fatal("staging invalidated current key")
	}
	f.activate(t, next)
	if code, _ := scannerRequest(t, client, f.url, issue.Credential, "GET", "/api/v1/probe", ""); code != 401 {
		t.Fatal("old key survived rotation")
	}
	if code, _ := scannerRequest(t, client, f.url, next.Credential, "GET", "/api/v1/status", ""); code != 200 {
		t.Fatal(code)
	}
	rotated, e := f.store.IssueScanner("machine", certificateDigest(f.leaf), []string{scannerProbeScope}, 1, false)
	if e != nil {
		t.Fatal(e)
	}
	f.activate(t, rotated)
	time.Sleep(1100 * time.Millisecond)
	if code, _ := scannerRequest(t, client, f.url, rotated.Credential, "GET", "/api/v1/probe", ""); code != 401 {
		t.Fatal("expired key worked")
	}
	current, e := f.store.IssueScanner("machine", certificateDigest(f.leaf), []string{scannerProbeScope}, 3600, false)
	if e != nil {
		t.Fatal(e)
	}
	f.activate(t, current)
	entered, release := make(chan struct{}), make(chan struct{})
	f.runtime.probe = func(w http.ResponseWriter, r *http.Request, p Principal) {
		close(entered)
		<-release
		respond(w, 200, map[string]string{"metadata": "must be withheld"})
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if code, body := scannerRequest(t, client, f.url, current.Credential, "GET", "/api/v1/probe", ""); code != 401 || strings.Contains(body, "must be withheld") {
			t.Error("inflight result released", code)
		}
	}()
	<-entered
	if e = f.store.RevokeScanner("machine"); e != nil {
		t.Fatal(e)
	}
	close(release)
	wg.Wait()
}
func TestScannerLimitsAndAuditOutage(t *testing.T) {
	f := newScannerFixture(t)
	issue := f.issue(t, "limited", []string{scannerProbeScope}, 3600)
	f.activate(t, issue)
	f.runtime.config.RequestsPerMinute = 1
	client := f.http(&f.client)
	if code, _ := scannerRequest(t, client, f.url, issue.Credential, "GET", "/api/v1/probe", ""); code != 200 {
		t.Fatal(code)
	}
	if code, _ := scannerRequest(t, client, f.url, issue.Credential, "GET", "/api/v1/probe", ""); code != 429 {
		t.Fatal("rate not enforced", code)
	}
	f.witness.unavailable.Store(true)
	if code, _ := scannerRequest(t, client, f.url, issue.Credential, "GET", "/api/v1/probe", ""); code != 503 {
		t.Fatal("audit outage bypass", code)
	}
	local, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer local.DB.Close()
	if _, e := NewScannerRuntime(&Server{Store: local, Gateway: &Gateway{}}, f.config); e == nil {
		t.Fatal("local audit admitted remote scanner")
	}
	remote := f.config
	remote.Listen = "0.0.0.0:8444"
	if _, e := remote.normalized(); e == nil {
		t.Fatal("remote listener enabled without opt-in")
	}
}
func TestScannerAuthorityInvalidatedByColdRecovery(t *testing.T) {
	f := newScannerFixture(t)
	issue := f.issue(t, "restore-machine", []string{scannerProbeScope}, 3600)
	f.activate(t, issue)
	if e := revokeSnapshotAccess(f.store); e != nil {
		t.Fatal(e)
	}
	if _, _, e := f.store.authenticateScanner(issue.Credential, certificateDigest(f.leaf)); e == nil {
		t.Fatal("archive revived scanner authority")
	}
}

func TestScannerWithholdsExecutedReadAfterCompletionAcknowledgementLoss(t *testing.T) {
	f := newScannerFixture(t)
	issue := f.issue(t, "completion-tool", []string{scannerProbeScope}, 3600)
	f.activate(t, issue)
	f.runtime.probe = func(w http.ResponseWriter, r *http.Request, p Principal) {
		f.witness.lostAck.Store(true)
		respond(w, 200, map[string]string{"metadata": "must not be released"})
	}
	code, body := scannerRequest(t, f.http(&f.client), f.url, issue.Credential, "GET", "/api/v1/probe", "")
	if code != 503 || strings.Contains(body, "must not be released") {
		t.Fatal("unacknowledged result released", code)
	}
}

func TestScannerDeniedAttributionDoesNotGuessFromSharedCertificate(t *testing.T) {
	f := newScannerFixture(t)
	first := f.issue(t, "first-machine", []string{scannerProbeScope}, 3600)
	f.activate(t, first)
	second := f.issue(t, "second-machine", []string{scannerStatusScope}, 3600)
	f.activate(t, second)
	_, actor, e := f.store.authenticateScanner(strings.Repeat("b", 64), certificateDigest(f.leaf))
	if e == nil || actor != "scanner:unidentified" {
		t.Fatal("unknown key attributed to an arbitrary certificate user")
	}
	metadata, _, _ := f.store.authenticateScanner(first.Credential, certificateDigest(f.leaf))
	f.store.RevokeScanner(first.Name)
	_, actor, e = f.store.authenticateScanner(first.Credential, certificateDigest(f.leaf))
	if e == nil || actor != "scanner:"+metadata.ID {
		t.Fatal("revoked access lost its actual identity")
	}
}
