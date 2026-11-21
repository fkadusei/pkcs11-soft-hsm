package auditretention

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/auditwitness"
	"example.com/soft-hsm/internal/privatefile"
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
)

type fixture struct {
	cfg                   Config
	directory, configPath string
	writer, observer      *auditlog.Client
	source, witness       *httptest.Server
	mu                    sync.Mutex
	records               []auditlog.Record
	mode, secret          string
	witnessDown           atomic.Bool
	onPage                func()
}

func privateTemp(t *testing.T) string {
	t.Helper()
	p, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func makeFixture(t *testing.T) *fixture {
	t.Helper()
	dir := privateTemp(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	writer := auditlog.Digest([]byte("writer" + t.Name()))
	reader := auditlog.Digest([]byte("reader" + t.Name()))
	stream := auditlog.Digest([]byte(t.Name()))
	w, e := auditwitness.Open(filepath.Join(dir, "witness"), stream, key, writer, reader)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { w.DB.Close() })
	f := &fixture{directory: filepath.Join(dir, "custody"), secret: auditlog.Digest([]byte("source" + t.Name()))}
	f.witness = httptest.NewTLSServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		if f.witnessDown.Load() {
			out.WriteHeader(503)
			return
		}
		w.Handler().ServeHTTP(out, r)
	}))
	t.Cleanup(f.witness.Close)
	ca := filepath.Join(dir, "witness-ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.witness.Certificate().Raw}), 0600)
	writerPath, readerPath := filepath.Join(dir, "writer.key"), filepath.Join(dir, "observer.key")
	privatefile.Write(writerPath, []byte(writer))
	privatefile.Write(readerPath, []byte(reader))
	wc := auditlog.Config{URL: f.witness.URL, Stream: stream, PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), CredentialFile: writerPath, CAFile: ca, TimeoutMS: 1000}
	f.writer, e = auditlog.NewClient(wc)
	if e != nil {
		t.Fatal(e)
	}
	wc.CredentialFile = readerPath
	f.observer, e = auditlog.NewClient(wc)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(wc)
	wcPath := filepath.Join(dir, "observer.json")
	privatefile.Write(wcPath, raw)
	f.source = httptest.NewTLSServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+f.secret {
			out.WriteHeader(401)
			return
		}
		if f.mode == "outage" {
			out.WriteHeader(503)
			return
		}
		if f.mode == "redirect" {
			http.Redirect(out, r, "https://127.0.0.1:1/private", 302)
			return
		}
		if r.URL.Path == "/api/v1/credentials" {
			role := "auditor"
			if f.mode == "bad-role" {
				role = "operator"
			}
			out.Header().Set("Content-Type", "application/json")
			json.NewEncoder(out).Encode(map[string]any{"role": role, "status": "active", "expires_at": time.Now().Unix() + 3600})
			return
		}
		if r.URL.Path != "/api/v1/audit/records" {
			out.WriteHeader(404)
			return
		}
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		through, _ := strconv.ParseInt(r.URL.Query().Get("through"), 10, 64)
		if after < 0 || through > int64(len(f.records)) {
			out.WriteHeader(409)
			return
		}
		end := through
		if end > after+auditlog.PageSize {
			end = after + auditlog.PageSize
		}
		records := append([]auditlog.Record{}, f.records[after:end]...)
		page := auditlog.Page{Version: 1, Profile: auditlog.Profile, Stream: stream, After: after, Through: through, Next: end, Records: records}
		switch f.mode {
		case "modified":
			if len(records) > 0 {
				page.Records[0].Event.Reason = "altered"
			}
		case "gap":
			if len(records) > 1 {
				page.Records = records[1:]
			}
		case "fork":
			previous := auditlog.Zero
			if after > 0 {
				previous = f.records[after-1].Hash
			}
			for i := range page.Records {
				page.Records[i].Event.Reason = "forged"
				page.Records[i].Previous = previous
				page.Records[i].Hash = page.Records[i].Sum()
				previous = page.Records[i].Hash
			}
		case "replay":
			page.After = 0
		}
		out.Header().Set("Content-Type", "application/json")
		if f.mode == "oversized" {
			out.Write([]byte(strings.Repeat("x", auditlog.PageBytes+1)))
			return
		}
		json.NewEncoder(out).Encode(page)
		if f.onPage != nil {
			fn := f.onPage
			f.onPage = nil
			fn()
		}
	}))
	t.Cleanup(f.source.Close)
	sourceCA := filepath.Join(dir, "source-ca.pem")
	os.WriteFile(sourceCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.source.Certificate().Raw}), 0600)
	credential := filepath.Join(dir, "source.key")
	privatefile.Write(credential, []byte(f.secret))
	f.cfg = Config{SourceURL: f.source.URL, CredentialFile: credential, CAFile: sourceCA, WitnessConfig: wcPath, IntervalSeconds: 1, StaleSeconds: 3, MaxLagRecords: 1, MaxBytes: 8 << 20}
	f.configPath = filepath.Join(dir, "retention.json")
	raw, _ = json.Marshal(f.cfg)
	privatefile.Write(f.configPath, raw)
	return f
}
func (f *fixture) append(t *testing.T, n int, large bool) {
	t.Helper()
	for range n {
		seq := int64(len(f.records)) + 1
		previous := auditlog.Zero
		if seq > 1 {
			previous = f.records[seq-2].Hash
		}
		reason := ""
		if large {
			reason = strings.Repeat("a", 3000)
		}
		record := auditlog.Record{Version: 1, Stream: f.writer.Config().Stream, Sequence: seq, Previous: previous, RecordedAt: time.Now().UTC().Format(time.RFC3339Nano), Kind: "intent", Event: auditlog.Event{ID: seq, At: time.Now().UTC().Format(time.RFC3339Nano), Actor: "fixture", Function: "C_Sign", Status: "intent", Reason: reason}}
		record.Hash = record.Sum()
		if _, e := f.writer.Commit(auditlog.Link{Stream: record.Stream, Sequence: seq, Previous: previous, Head: record.Hash}); e != nil {
			t.Fatal(e)
		}
		f.records = append(f.records, record)
	}
}
func (f *fixture) open(t *testing.T) *Collector {
	t.Helper()
	c, e := Open(f.directory, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func TestContinuousPrefixRetentionRestartAndRecoveryExport(t *testing.T) {
	f := makeFixture(t)
	f.append(t, 260, false)
	c := f.open(t)
	f.mu.Lock()
	f.onPage = func() { f.append(t, 3, false) }
	f.mu.Unlock()
	h, e := c.Sync(context.Background(), f.cfg)
	if e != nil || h.RetainedSequence != 260 || h.LagRecords != 3 || h.Ready {
		t.Fatalf("active-writer prefix: %+v %v", h, e)
	}
	h, e = c.Sync(context.Background(), f.cfg)
	if e != nil || !h.Ready || h.RetainedSequence != 263 {
		t.Fatalf("catchup: %+v %v", h, e)
	}
	if h.Current(time.Now().Add(10 * time.Second)).Ready {
		t.Fatal("stale health remained ready")
	}
	if _, e := Open(f.directory, f.cfg); e == nil {
		t.Fatal("second writer admitted")
	}
	c.Close()
	c = f.open(t)
	defer c.Close()
	f.source.Close()
	output := filepath.Join(privateTemp(t), "recovery.jsonl")
	if e = Export(f.directory, f.configPath, output); e != nil {
		t.Fatal(e)
	}
	file, _ := os.Open(output)
	defer file.Close()
	head, _ := f.observer.Head()
	if n, e := auditlog.VerifyExport(file, head); e != nil || n != 263 {
		t.Fatal(n, e)
	}
	b, _ := os.ReadFile(output)
	if strings.Contains(string(b), f.secret) {
		t.Fatal("credential leaked")
	}
	info, _ := os.Stat(output)
	if info.Mode().Perm() != 0600 {
		t.Fatal("export exposed")
	}
	if Export(f.directory, f.configPath, output) == nil {
		t.Fatal("overwrote export")
	}
}
func TestUntrustedPagesCannotAdvanceCustody(t *testing.T) {
	for _, mode := range []string{"modified", "gap", "fork", "replay", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			f := makeFixture(t)
			f.append(t, 3, false)
			c := f.open(t)
			defer c.Close()
			if _, e := c.Sync(context.Background(), f.cfg); e != nil {
				t.Fatal(e)
			}
			f.append(t, 4, false)
			f.mu.Lock()
			f.mode = mode
			f.mu.Unlock()
			h, e := c.Sync(context.Background(), f.cfg)
			if e == nil || h.Ready {
				t.Fatal("invalid evidence admitted")
			}
			cp, e := c.verify(f.observer)
			if e != nil || cp.Sequence != 3 {
				t.Fatal("prior checkpoint lost", e)
			}
			f.mu.Lock()
			f.mode = ""
			f.mu.Unlock()
			if h, e = c.Sync(context.Background(), f.cfg); e != nil || !h.Ready {
				t.Fatal("recovery failed", e)
			}
		})
	}
}
func TestAuthOutagesBudgetAndTampering(t *testing.T) {
	f := makeFixture(t)
	f.append(t, 3, false)
	c := f.open(t)
	if _, e := c.Sync(context.Background(), f.cfg); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(f.cfg.CredentialFile, []byte("wrong-credential-for-idle-poll"), 0600)
	h, e := c.Sync(context.Background(), f.cfg)
	if e == nil || h.Failure != "source_authentication" || h.Ready {
		t.Fatal("idle revocation undetected", h, e)
	}
	os.WriteFile(f.cfg.CredentialFile, []byte(f.secret), 0600)
	f.witnessDown.Store(true)
	h, e = c.Sync(context.Background(), f.cfg)
	if e == nil || h.Failure != "witness_unavailable" {
		t.Fatal(h, e)
	}
	f.witnessDown.Store(false)
	f.mu.Lock()
	f.mode = "outage"
	f.mu.Unlock()
	if h, e = c.Sync(context.Background(), f.cfg); e == nil || h.Ready {
		t.Fatal("source outage hidden")
	}
	f.mu.Lock()
	f.mode = ""
	f.mu.Unlock()
	f.append(t, 100, true)
	small := f.cfg
	small.MaxBytes = 256 << 10
	if h, e = c.Sync(context.Background(), small); e == nil || h.Ready {
		t.Fatal("storage limit ignored")
	}
	cp, e := c.verify(f.observer)
	if e != nil || cp.Sequence != 3 {
		t.Fatal("partial batch committed", e)
	}
	if e = Export(f.directory, f.configPath, filepath.Join(privateTemp(t), "gap.jsonl")); e == nil {
		t.Fatal("incomplete disaster history exported as complete")
	}
	if h, e = c.Sync(context.Background(), f.cfg); e != nil || !h.Ready {
		t.Fatal("storage budget recovery", h, e)
	}
	if _, e = c.db.Exec("UPDATE records SET record='{}' WHERE sequence=1"); e != nil {
		t.Fatal(e)
	}
	c.Close()
	if bad, e := Open(f.directory, f.cfg); e == nil {
		bad.Close()
		t.Fatal("tampered custody reopened")
	}
}
func TestTransportBoundariesAndWitnessRebinding(t *testing.T) {
	f := makeFixture(t)
	f.append(t, 2, false)
	c := f.open(t)
	defer c.Close()
	remote := f.cfg
	remote.SourceURL = "http://example.net"
	if _, e := remote.normalized(); e == nil {
		t.Fatal("remote HTTP admitted")
	}
	bad := f.cfg
	bad.CAFile = ""
	if h, e := c.Sync(context.Background(), bad); e == nil || h.Ready {
		t.Fatal("untrusted TLS accepted")
	}
	f.mu.Lock()
	f.mode = "redirect"
	f.mu.Unlock()
	if h, e := c.Sync(context.Background(), f.cfg); e == nil || h.Ready {
		t.Fatal("redirect accepted")
	}
	f.mu.Lock()
	f.mode = ""
	f.mu.Unlock()
	wc := f.observer.Config()
	wc.Stream = auditlog.Digest([]byte("different"))
	raw, _ := json.Marshal(wc)
	os.WriteFile(f.cfg.WitnessConfig, raw, 0600)
	if h, e := c.Sync(context.Background(), f.cfg); e == nil || h.Failure != "integrity_error" {
		t.Fatal("witness identity rebound", h, e)
	}
}

func TestReadinessCheckDoesNotCreateCustodyOrCommitWitnessState(t *testing.T) {
	f := makeFixture(t)
	f.append(t, 3, false)
	before, e := f.observer.Head()
	if e != nil {
		t.Fatal(e)
	}
	result, e := Check(context.Background(), f.cfg, false)
	if e != nil || result["source_prefix_verified"] != true {
		t.Fatal(result, e)
	}
	if _, e = os.Stat(f.directory); !os.IsNotExist(e) {
		t.Fatal("readiness check created custody storage")
	}
	after, e := f.observer.Head()
	if e != nil || after.Sequence != before.Sequence || after.Head != before.Head {
		t.Fatal("readiness check changed witnessed history", e)
	}
	f.mu.Lock()
	f.mode = "bad-role"
	f.mu.Unlock()
	if _, e = Check(context.Background(), f.cfg, true); e == nil {
		t.Fatal("operating role accepted for collector")
	}
}
