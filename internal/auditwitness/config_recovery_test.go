package auditwitness

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"example.com/soft-hsm/internal/auditlog"
	"filippo.io/age"
)

type configFixture struct {
	state          recoveryFixture
	options        ConfigurationRecoveryOptions
	files          map[string][]byte
	ca             *x509.Certificate
	caKey, leafKey *ecdsa.PrivateKey
}

func jsonBytes(v any) []byte { b, _ := json.Marshal(v); return b }
func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
func keyPEM(key any) []byte {
	b, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
}
func configFixtureForTest(t *testing.T) configFixture {
	t.Helper()
	f := fixture(t)
	stateOptions := f.archive(t, nil)
	if _, e := Recover(stateOptions); e != nil {
		t.Fatal(e)
	}
	base := filepath.Join(filepath.Dir(f.options.Target), "archived-layout")
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if e != nil {
		t.Fatal(e)
	}
	ca, _ := x509.ParseCertificate(caDER)
	p := activationConfiguration{Version: 1, Context: "kind-synthetic-source", Namespace: "hsm-lab", SourcePVCUID: "synthetic-source-pvc", Witness: activationWitness{Namespace: "fixture", Deployment: "witness", PVC: "witness-data", PVCUID: "synthetic-witness-pvc", Observer: filepath.Join(base, "observer/config.json"), LocalPort: 18444, RemotePort: 8443, Stream: f.checkpoint.Stream, PublicKey: f.options.PublicKey}}
	p.Collector.Config = filepath.Join(base, "collector/config.json")
	p.Collector.Data = filepath.Join(filepath.Dir(base), "never-open-archived-custody")
	p.Collector.Port = 18089
	p.Custody.Selection = filepath.Join(filepath.Dir(base), "never-open-archive-selection.json")
	writer := auditlog.Config{URL: "https://witness.fixture.svc:8443", Stream: f.checkpoint.Stream, PublicKey: f.options.PublicKey, CredentialFile: "/run/witness/writer.key", CAFile: "/run/witness/ca.pem", TimeoutMS: 1000}
	observer := writer
	observer.URL = "https://127.0.0.1:18444"
	observer.CredentialFile = filepath.Join(base, "observer/reader.key")
	observer.CAFile = filepath.Join(base, "observer/ca.pem")
	collector := map[string]any{"source_url": "http://127.0.0.1:8084", "credential_file": filepath.Join(base, "collector/source-auditor.key"), "ca_file": "", "witness_config": p.Witness.Observer, "allow_loopback_http": true, "interval_seconds": 5, "stale_seconds": 30, "max_lag_records": 128, "max_bytes": 1048576}
	files := map[string][]byte{"issuer/ca.pem": certPEM(caDER), "issuer/ca.key": keyPEM(caKey), "issuer/server.key": keyPEM(leafKey), "writer/config.json": jsonBytes(writer), "writer/writer.key": f.files["writer.key"], "writer/ca.pem": certPEM(caDER), "observer/config.json": jsonBytes(observer), "observer/reader.key": f.files["reader.key"], "observer/ca.pem": certPEM(caDER), "collector/config.json": jsonBytes(collector), "collector/source-auditor.key": []byte(auditlog.Digest([]byte("synthetic finite auditor"))), "activation-profile.json": jsonBytes(p)}
	o := ConfigurationRecoveryOptions{RecoveryOptions: RecoveryOptions{Archive: filepath.Join(filepath.Dir(base), "config.age"), IdentityFile: f.options.IdentityFile, PublicKey: f.options.PublicKey, CheckpointFile: f.options.CheckpointFile, Target: filepath.Join(filepath.Dir(base), "config-restored")}, StateDirectory: f.options.Target, CAFingerprint: auditlog.Digest(caDER), SourceContext: p.Context, SourceNamespace: p.Namespace, SourcePVCUID: p.SourcePVCUID, SourceURL: "http://127.0.0.1:8084"}
	c := configFixture{state: f, options: o, files: files, ca: ca, caKey: caKey, leafKey: leafKey}
	c.issueLeaf(t, false, false)
	return c
}
func (c *configFixture) issueLeaf(t *testing.T, expired, wrongName bool) {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "synthetic leaf"}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"witness.fixture.svc"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if expired {
		template.NotAfter = time.Now().Add(-time.Hour)
	}
	if wrongName {
		template.DNSNames = []string{"wrong.fixture"}
		template.IPAddresses = nil
	}
	der, e := x509.CreateCertificate(rand.Reader, template, c.ca, c.leafKey.Public(), c.caKey)
	if e != nil {
		t.Fatal(e)
	}
	c.files["issuer/server.crt"] = certPEM(der)
	c.options.LeafFingerprint = auditlog.Digest(der)
}
func (c configFixture) archive(t *testing.T, extra *tar.Header) ConfigurationRecoveryOptions {
	t.Helper()
	m := configurationManifest{Kind: "hsm-lab-staging-config-custody", Version: 1, PrivateMaterial: true}
	for _, n := range configurationNames {
		if b, ok := c.files[n]; ok {
			m.Files = append(m.Files, stateEntry{Path: n, Size: int64(len(b)), SHA256: auditlog.Digest(b)})
		}
	}
	var plain bytes.Buffer
	tw := tar.NewWriter(&plain)
	for _, n := range append([]string{"manifest.json"}, configurationNames...) {
		b, ok := c.files[n]
		if n == "manifest.json" {
			b = jsonBytes(m)
			ok = true
		}
		if !ok {
			continue
		}
		if e := tw.WriteHeader(&tar.Header{Name: n, Mode: 0600, Size: int64(len(b)), Typeflag: tar.TypeReg}); e != nil {
			t.Fatal(e)
		}
		tw.Write(b)
	}
	if extra != nil {
		if e := tw.WriteHeader(extra); e != nil {
			t.Fatal(e)
		}
		if extra.Size > 0 {
			tw.Write(make([]byte, extra.Size))
		}
	}
	tw.Close()
	var cipher bytes.Buffer
	w, e := age.Encrypt(&cipher, c.state.identity.Recipient())
	if e != nil {
		t.Fatal(e)
	}
	w.Write(plain.Bytes())
	w.Close()
	if e = os.WriteFile(c.options.Archive, cipher.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
	o := c.options
	o.ArchiveSHA256 = auditlog.Digest(cipher.Bytes())
	return o
}
func TestOriginalConfigurationRecoveryPreservesExactBytesWithoutActivation(t *testing.T) {
	c := configFixtureForTest(t)
	o := c.archive(t, nil)
	r, e := RecoverConfiguration(o)
	if e != nil || !r.OriginalTLSAndConfiguration || r.ActivationSelected || r.CustodyConfirmed || r.LiveActivation || r.ValidatedFiles != 13 {
		t.Fatalf("configuration recover: %v", e)
	}
	for _, n := range configurationNames {
		b, e := os.ReadFile(filepath.Join(o.Target, n))
		if e != nil || !bytes.Equal(b, c.files[n]) {
			t.Fatal("archived config changed")
		}
		i, _ := os.Stat(filepath.Join(o.Target, n))
		if i.Mode().Perm() != 0600 {
			t.Fatal("configuration not private")
		}
	}
	if _, e = RecoverConfiguration(o); e == nil {
		t.Fatal("existing configuration replaced")
	}
}
func TestOriginalConfigurationRecoveryRejectsInvalidTrustAndLinks(t *testing.T) {
	for _, which := range []string{"wrong-ca-key", "wrong-server-key", "wrong-ca-pin", "wrong-leaf-pin", "expired", "wrong-name", "writer-key", "observer-key", "unsafe-http", "bad-reference", "bad-source-pvc", "reviewed-custody", "unknown-json", "budget"} {
		t.Run(which, func(t *testing.T) {
			c := configFixtureForTest(t)
			switch which {
			case "wrong-ca-key":
				c.files["issuer/ca.key"] = c.files["issuer/server.key"]
			case "wrong-server-key":
				c.files["issuer/server.key"] = c.files["issuer/ca.key"]
			case "wrong-ca-pin":
				c.options.CAFingerprint = auditlog.Zero
			case "wrong-leaf-pin":
				c.options.LeafFingerprint = auditlog.Zero
			case "expired":
				c.issueLeaf(t, true, false)
			case "wrong-name":
				c.issueLeaf(t, false, true)
			case "writer-key":
				c.files["writer/writer.key"] = []byte(auditlog.Zero)
			case "observer-key":
				c.files["observer/reader.key"] = []byte(auditlog.Zero)
			case "unsafe-http":
				var v map[string]any
				json.Unmarshal(c.files["observer/config.json"], &v)
				v["url"] = "http://127.0.0.1:18444"
				v["allow_loopback_http"] = true
				c.files["observer/config.json"] = jsonBytes(v)
			case "bad-reference":
				var v map[string]any
				json.Unmarshal(c.files["collector/config.json"], &v)
				v["witness_config"] = "/unapproved/config.json"
				c.files["collector/config.json"] = jsonBytes(v)
			case "bad-source-pvc":
				c.options.SourcePVCUID = "different-source"
			case "reviewed-custody":
				var v activationConfiguration
				json.Unmarshal(c.files["activation-profile.json"], &v)
				v.Custody.Reviewed = true
				v.Custody.Confirmed = true
				c.files["activation-profile.json"] = jsonBytes(v)
			case "unknown-json":
				var v map[string]any
				json.Unmarshal(c.files["writer/config.json"], &v)
				v["unexpected"] = "field"
				c.files["writer/config.json"] = jsonBytes(v)
			case "budget":
				var v map[string]any
				json.Unmarshal(c.files["collector/config.json"], &v)
				v["max_bytes"] = 1
				c.files["collector/config.json"] = jsonBytes(v)
			}
			o := c.archive(t, nil)
			if _, e := RecoverConfiguration(o); e == nil {
				t.Fatal("invalid original configuration accepted")
			}
			if _, e := os.Lstat(o.Target); !os.IsNotExist(e) {
				t.Fatal("invalid archive published target")
			}
		})
	}
}
func TestOriginalConfigurationRecoveryRejectsArchiveAttacks(t *testing.T) {
	for _, which := range []string{"traversal", "link", "duplicate", "missing", "wrong-hash", "wrong-identity", "corrupt"} {
		t.Run(which, func(t *testing.T) {
			c := configFixtureForTest(t)
			var extra *tar.Header
			switch which {
			case "traversal":
				extra = &tar.Header{Name: "../outside", Typeflag: tar.TypeReg, Size: 1}
			case "link":
				extra = &tar.Header{Name: "issuer/ca.key", Typeflag: tar.TypeSymlink, Linkname: "/tmp/outside"}
			case "duplicate":
				extra = &tar.Header{Name: "issuer/ca.pem", Typeflag: tar.TypeReg, Size: 1}
			case "missing":
				delete(c.files, "issuer/server.key")
			}
			o := c.archive(t, extra)
			switch which {
			case "wrong-hash":
				o.ArchiveSHA256 = auditlog.Zero
			case "wrong-identity":
				other, _ := age.GenerateX25519Identity()
				os.WriteFile(o.IdentityFile, []byte(other.String()), 0600)
			case "corrupt":
				b, _ := os.ReadFile(o.Archive)
				b[len(b)-1] ^= 1
				os.WriteFile(o.Archive, b, 0600)
				o.ArchiveSHA256 = auditlog.Digest(b)
			}
			if _, e := RecoverConfiguration(o); e == nil {
				t.Fatal("unsafe configuration archive accepted")
			}
			if _, e := os.Lstat(o.Target); !os.IsNotExist(e) {
				t.Fatal("rejected archive published target")
			}
		})
	}
}
