package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fixture() Report {
	kem := Mechanism{ID: 23, Hex: "0x00000017", Name: "ML-KEM encapsulation / decapsulation", PKCS11: "CKM_ML_KEM", Family: "ML-KEM", Profile: "512/768/1024"}
	dsa := Mechanism{ID: 29, Hex: "0x0000001D", Name: "ML-DSA signatures", PKCS11: "CKM_ML_DSA", Family: "ML-DSA", Profile: "Pure"}
	return Report{Version: 1, Generated: "2026-10-11T02:00:00Z", Engine: "fixture engine", Tokens: []Token{{Serial: "test-token", Label: "PQC", Initialized: true, Scope: "public token key objects only; private and secret objects not inspected", Mechanisms: []Capability{{Mechanism: kem, Operations: []string{"encapsulate", "decapsulate"}}, {Mechanism: dsa, Operations: []string{"sign", "verify"}}}, Keys: []Key{{Class: "public", Type: 0x49, Algorithm: "ML-KEM", ParameterSet: "768", Token: true}}}}, Policy: []Mechanism{kem, dsa}, KeyTypes: []KeyCount{{Token: "test-token", Type: 0x49, Algorithm: "ML-KEM", Class: "public", ParameterSet: "768", Objects: 1}}, Usage: UsageReport{ThroughID: 999, Retained: 999, Entries: []Usage{{Mechanism: dsa, Token: "test-token", Function: "C_Sign", Confirmed: 1, Unclassified: 2, Queries: 3, Denied: 1, Unresolved: 1}}}, Notes: []string{"Historical calls remain unclassified; queries are not executions."}}
}
func serveReport(w http.ResponseWriter, r Report) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(r)
}
func config(url string) Config {
	return Config{URL: url, Credential: "test-management-credential", Timeout: 2 * time.Second}
}
func TestPublicHTTPProbeAndNamedEvidence(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/api/v1/probe" || r.Header.Get("Authorization") != "Bearer test-management-credential" {
			t.Error("incorrect external API request")
		}
		serveReport(w, fixture())
	}))
	defer server.Close()
	result, e := probe(context.Background(), config(server.URL))
	if e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	textReport(&out, result)
	for _, expected := range []string{"ML-KEM", "ML-DSA", "999 retained", "1 confirmed", "2 historical unclassified", "3 queries", "1 unresolved"} {
		if !strings.Contains(out.String(), expected) {
			t.Fatalf("lost evidence %q", expected)
		}
	}
	if calls.Load() != 1 || strings.Contains(out.String(), "test-management-credential") {
		t.Fatal("unexpected retry or credential output")
	}
}
func TestAuthenticatedPOSTAndScope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if r.Method != "POST" || body["token"] != "test-token" || body["pin"] != "private-fixture-pin" {
			t.Error("PIN did not travel in authenticated request body")
		}
		report := fixture()
		report.Tokens[0].Scope = "authenticated token objects; private and secret key metadata included"
		report.Tokens[0].Keys = append(report.Tokens[0].Keys, Key{Class: "private", Algorithm: "ML-KEM", Sensitive: true})
		report.KeyTypes = append(report.KeyTypes, KeyCount{Token: "test-token", Algorithm: "ML-KEM", Class: "private", Objects: 1})
		serveReport(w, report)
	}))
	defer server.Close()
	c := config(server.URL)
	c.Token = "test-token"
	c.PIN = "private-fixture-pin"
	result, e := probe(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), c.PIN) || strings.Contains(string(encoded), c.Credential) {
		t.Fatal("authentication input in exported report")
	}
}
func TestRejectedScopesIncompleteAndInconsistentReports(t *testing.T) {
	for _, kind := range []string{"version", "scope", "missing", "count", "selected", "out_of_scope"} {
		t.Run(kind, func(t *testing.T) {
			r := fixture()
			selected := ""
			switch kind {
			case "version":
				r.Version = 2
			case "scope":
				r.Tokens[0].Scope = ""
			case "missing":
				r.Usage.Entries = nil
			case "count":
				r.Usage.Entries[0].Inferred = 2
			case "selected":
				selected = "missing-token"
			case "out_of_scope":
				r.Tokens[0].Keys[0].Class = "private"
			}
			if e := r.validate(selected); e == nil {
				t.Fatal("misleading report accepted")
			}
		})
	}
}
func TestRedirectAndErrorBodiesNeverLeakOrRetry(t *testing.T) {
	var followed atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Add(1) }))
	defer target.Close()
	for _, status := range []int{302, 401, 403, 422, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", target.URL)
				w.WriteHeader(status)
				fmt.Fprint(w, "reflected-private-pin reflected-credential")
			}))
			defer server.Close()
			_, e := probe(context.Background(), config(server.URL))
			if e == nil || strings.Contains(e.Error(), "reflected") {
				t.Fatalf("error body exposed: %v", e)
			}
			if calls.Load() != 1 || followed.Load() != 0 {
				t.Fatal("redirect followed or request retried")
			}
		})
	}
}
func TestTLSVerificationAndCustomCA(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveReport(w, fixture()) }))
	defer server.Close()
	c := config(server.URL)
	if _, e := probe(context.Background(), c); e == nil {
		t.Fatal("untrusted certificate accepted")
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600)
	c.CAFile = ca
	if _, e := probe(context.Background(), c); e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})) {
		t.Fatal("invalid test CA")
	}
}
func TestRemoteHTTPAndSecretURLRejected(t *testing.T) {
	for _, url := range []string{"http://example.com", "http://127.0.0.1@evil.example", "https://secret@example.com", "http://localhost/?token=secret", "file:///tmp/report", "https://example.com/#secret"} {
		if _, e := endpoint(url); e == nil {
			t.Fatalf("unsafe address accepted: %s", url)
		}
	}
	for _, url := range []string{"http://localhost:8084", "http://127.0.0.1:8084", "http://[::1]:8084", "https://example.com/prefix"} {
		if _, e := endpoint(url); e != nil {
			t.Fatal(e)
		}
	}
}
func TestTimeoutNoRetry(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); <-r.Context().Done() }))
	defer server.Close()
	c := config(server.URL)
	c.Timeout = 20 * time.Millisecond
	if _, e := probe(context.Background(), c); e == nil {
		t.Fatal("timeout not reported")
	}
	if calls.Load() != 1 {
		t.Fatal("timeout retried")
	}
}
func TestInvalidContentAndBoundedResponse(t *testing.T) {
	for _, kind := range []string{"html", "truncated", "multiple", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch kind {
				case "html":
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, "<html>")
				case "truncated":
					fmt.Fprint(w, `{"version":1`)
				case "multiple":
					serveReport(w, fixture())
					fmt.Fprint(w, `{}`)
				case "oversized":
					fmt.Fprint(w, strings.Repeat(" ", int(maxResponse)+1))
				}
			}))
			defer server.Close()
			if _, e := probe(context.Background(), config(server.URL)); e == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
}
func TestCLIPrivateInputOutputAndNoOverwrite(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveReport(w, fixture()) }))
	defer server.Close()
	dir := t.TempDir()
	key := filepath.Join(dir, "credential")
	os.WriteFile(key, []byte("test-management-credential\n"), 0600)
	output := filepath.Join(dir, "probe.json")
	var stdout, stderr bytes.Buffer
	args := []string{"--url", server.URL, "--credential-file", key, "--json", "--output", output}
	if code := run(args, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	stat, e := os.Stat(output)
	if e != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("output not private")
	}
	data, _ := os.ReadFile(output)
	var result Result
	if json.Unmarshal(data, &result) != nil || result.Report.Version != 1 {
		t.Fatal("invalid output envelope")
	}
	if code := run(args, strings.NewReader(""), &stdout, &stderr); code == 0 {
		t.Fatal("existing report overwritten")
	}
	os.Chmod(key, 0644)
	if _, e := privateFile(key); e == nil {
		t.Fatal("exposed credential file accepted")
	}
}
func TestUnknownFieldsExcludedAndTerminalControlsSanitized(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		report := fixture()
		report.Engine = "engine\x1b[31m\nspoof"
		data, _ := json.Marshal(report)
		data = append(data[:len(data)-1], []byte(`,"private_value":"must-not-export"}`)...)
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	}))
	defer server.Close()
	result, e := probe(context.Background(), config(server.URL))
	if e != nil {
		t.Fatal(e)
	}
	exported, _ := json.Marshal(result)
	var human bytes.Buffer
	textReport(&human, result)
	if strings.Contains(string(exported), "must-not-export") || strings.ContainsAny(human.String(), "\x1b") {
		t.Fatal("unknown field or terminal control leaked")
	}
}
func TestCredentialStdinAndOptionValidation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveReport(w, fixture()) }))
	defer server.Close()
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--url", server.URL, "--credential-stdin", "--json"}, strings.NewReader("test-management-credential\n"), &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	if strings.Contains(stdout.String(), "test-management-credential") {
		t.Fatal("stdin credential exported")
	}
	if code := run([]string{"--credential-stdin", "--credential-file", "missing"}, strings.NewReader("secret"), &stdout, &stderr); code == 0 {
		t.Fatal("two credential sources accepted")
	}
}

func TestAuthenticationReflectionRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		report := fixture()
		report.Engine = "test-management-credential"
		serveReport(w, report)
	}))
	defer server.Close()
	if _, e := probe(context.Background(), config(server.URL)); e == nil || strings.Contains(e.Error(), "test-management-credential") {
		t.Fatal("reflected credential accepted or printed")
	}
}
