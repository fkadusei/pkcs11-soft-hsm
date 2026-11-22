package auditwitness

import (
	"archive/tar"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"crypto/ed25519"
	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
	"example.com/soft-hsm/internal/retentionbudget"
	"filippo.io/age"
)

type retentionConfiguration struct {
	SourceURL         string `json:"source_url"`
	CredentialFile    string `json:"credential_file"`
	CAFile            string `json:"ca_file"`
	WitnessConfig     string `json:"witness_config"`
	AllowLoopbackHTTP bool   `json:"allow_loopback_http"`
	IntervalSeconds   int    `json:"interval_seconds"`
	StaleSeconds      int    `json:"stale_seconds"`
	MaxLagRecords     int64  `json:"max_lag_records"`
	MaxBytes          int64  `json:"max_bytes"`
}

var configurationNames = []string{"issuer/ca.pem", "issuer/ca.key", "issuer/server.crt", "issuer/server.key", "writer/config.json", "writer/writer.key", "writer/ca.pem", "observer/config.json", "observer/reader.key", "observer/ca.pem", "collector/config.json", "collector/source-auditor.key", "activation-profile.json"}

type ConfigurationRecoveryOptions struct {
	RecoveryOptions
	StateDirectory, CAFingerprint, LeafFingerprint, SourceContext, SourceNamespace, SourcePVCUID, SourceURL string
}
type ConfigurationRecoveryReceipt struct {
	RecoveryReceipt
	OriginalTLSAndConfiguration bool   `json:"original_tls_and_configuration_validated"`
	CertificateExpires          string `json:"server_certificate_expires_at"`
	ActivationSelected          bool   `json:"activation_profile_selected"`
	CustodyConfirmed            bool   `json:"off_device_custody_confirmed"`
}
type configurationManifest struct {
	Kind            string       `json:"kind"`
	Version         int          `json:"version"`
	PrivateMaterial bool         `json:"contains_private_service_and_tls_material"`
	AgeIdentity     bool         `json:"contains_age_recovery_identity"`
	Files           []stateEntry `json:"files"`
}
type activationWitness struct {
	Namespace  string `json:"namespace"`
	Deployment string `json:"deployment"`
	PVC        string `json:"pvc"`
	PVCUID     string `json:"pvc_uid"`
	Observer   string `json:"observer_config"`
	LocalPort  int    `json:"local_port"`
	RemotePort int    `json:"remote_port"`
	Stream     string `json:"stream"`
	PublicKey  string `json:"public_key"`
}
type activationConfiguration struct {
	Version      int               `json:"version"`
	Context      string            `json:"context"`
	Namespace    string            `json:"namespace"`
	SourcePVCUID string            `json:"source_pvc_uid"`
	Witness      activationWitness `json:"witness"`
	Collector    struct {
		Config string `json:"config"`
		Data   string `json:"data_dir"`
		Port   int    `json:"health_port"`
	} `json:"collector"`
	Custody struct {
		Reviewed  bool   `json:"reviewed"`
		Confirmed bool   `json:"off_device_confirmed"`
		Selection string `json:"selection_file"`
	} `json:"custody"`
}

func privateTargetParent(target string) error {
	if !filepath.IsAbs(target) || privatefile.Available(target) != nil {
		return errors.New("new absolute target required")
	}
	i, e := os.Lstat(filepath.Dir(target))
	if e != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 || i.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return errors.New("private owner-only target parent required")
	}
	return nil
}
func configurationArchive(o ConfigurationRecoveryOptions) (map[string][]byte, error) {
	raw, e := privatefile.Read(o.IdentityFile)
	if e != nil {
		return nil, e
	}
	keys, e := age.ParseIdentities(bytes.NewReader(raw))
	if e != nil || len(keys) != 1 {
		return nil, errors.New("one age identity required")
	}
	key, ok := keys[0].(*age.X25519Identity)
	if !ok {
		return nil, errors.New("X25519 required")
	}
	f, e := os.OpenFile(o.Archive, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return nil, errors.New("configuration archive budget")
	}
	cipher, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if e != nil || len(cipher) > 2<<20 || auditlog.Digest(cipher) != o.ArchiveSHA256 {
		return nil, errors.New("configuration ciphertext digest differs")
	}
	r, e := age.Decrypt(bytes.NewReader(cipher), key)
	if e != nil {
		return nil, e
	}
	plain, e := io.ReadAll(io.LimitReader(r, (1<<20)+1))
	if e != nil || len(plain) > 1<<20 {
		return nil, errors.New("configuration authentication or size failed")
	}
	allowed := map[string]bool{"manifest.json": true}
	for _, n := range configurationNames {
		allowed[n] = true
	}
	files := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(plain))
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		_, exists := files[h.Name]
		if !allowed[h.Name] || exists || h.Typeflag != tar.TypeReg || len(h.PAXRecords) != 0 || h.Linkname != "" || h.Size < 0 || h.Size > 65536 {
			return nil, errors.New("unsafe configuration archive member")
		}
		if strings.HasPrefix(h.Name, "writer/") && h.Name != "writer/ca.pem" || strings.HasPrefix(h.Name, "observer/") && h.Name != "observer/ca.pem" || strings.HasPrefix(h.Name, "collector/") {
			if h.Size > 8192 {
				return nil, errors.New("runtime configuration size exceeds reader limit")
			}
		}
		b, e := io.ReadAll(tr)
		if e != nil || int64(len(b)) != h.Size {
			return nil, errors.New("incomplete configuration member")
		}
		files[h.Name] = b
	}
	if len(files) != len(allowed) {
		return nil, errors.New("missing configuration files")
	}
	var m configurationManifest
	if auditlog.Decode(bytes.NewReader(files["manifest.json"]), &m) != nil || m.Kind != "hsm-lab-staging-config-custody" || m.Version != 1 || !m.PrivateMaterial || m.AgeIdentity || len(m.Files) != len(configurationNames) {
		return nil, errors.New("configuration manifest differs")
	}
	seen := map[string]bool{}
	for _, entry := range m.Files {
		if !allowed[entry.Path] || entry.Path == "manifest.json" || seen[entry.Path] || entry.Size != int64(len(files[entry.Path])) || entry.SHA256 != auditlog.Digest(files[entry.Path]) {
			return nil, errors.New("configuration member digest differs")
		}
		seen[entry.Path] = true
	}
	return files, nil
}
func oneCertificate(b []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("one PEM certificate required")
	}
	return x509.ParseCertificate(block.Bytes)
}
func absoluteReference(s string) bool {
	return filepath.IsAbs(s) && filepath.Clean(s) == s && !strings.ContainsRune(s, 0)
}
func httpsOrigin(s string) (*url.URL, error) {
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("HTTPS origin required")
	}
	return u, nil
}

// RecoverConfiguration prepares exact archived bytes only. No archived path is
// followed, no URL is contacted, and no activation or custody state is selected.
func RecoverConfiguration(o ConfigurationRecoveryOptions) (receipt ConfigurationRecoveryReceipt, err error) {
	phase := "options"
	defer func() {
		if err != nil {
			err = errors.New("configuration recovery rejected at " + phase + "; private diagnostics suppressed")
		}
	}()
	if privateTargetParent(o.Target) != nil || !auditlog.ValidDigest(o.ArchiveSHA256) || !auditlog.ValidDigest(o.PublicKey) || !auditlog.ValidDigest(o.CAFingerprint) || !auditlog.ValidDigest(o.LeafFingerprint) || o.SourceContext == "" || o.SourceNamespace == "" || o.SourcePVCUID == "" {
		return receipt, errors.New("trusted inputs required")
	}
	phase = "archive-authentication"
	files, e := configurationArchive(o)
	if e != nil {
		return receipt, e
	}
	phase = "witness-binding"
	raw, e := privatefile.Read(o.CheckpointFile)
	if e != nil {
		return receipt, e
	}
	var cp auditlog.Checkpoint
	pin, _ := hex.DecodeString(o.PublicKey)
	if auditlog.Decode(bytes.NewReader(raw), &cp) != nil || !auditlog.ValidStream(cp.Stream) || cp.Verify(ed25519.PublicKey(pin), cp.Stream, cp.Nonce) != nil {
		return receipt, errors.New("signed anchor differs")
	}
	if e = validateRecoveryDB(filepath.Join(o.StateDirectory, "witness.sqlite"), o.PublicKey, cp); e != nil {
		return receipt, e
	}
	for name, wanted := range map[string]string{"stream.id": cp.Stream, "public.key": o.PublicKey} {
		b, e := privatefile.Read(filepath.Join(o.StateDirectory, name))
		if e != nil || strings.TrimSpace(string(b)) != wanted {
			return receipt, errors.New("recovered state differs")
		}
	}
	for _, role := range []struct{ file, state string }{{"writer/writer.key", "writer.key"}, {"observer/reader.key", "reader.key"}} {
		b, e := privatefile.Read(filepath.Join(o.StateDirectory, role.state))
		if e != nil || !bytes.Equal(bytes.TrimSpace(b), bytes.TrimSpace(files[role.file])) {
			return receipt, errors.New("service credential differs from retained witness")
		}
	}
	phase = "tls-identity"
	ca, e := oneCertificate(files["issuer/ca.pem"])
	if e != nil {
		return receipt, e
	}
	leaf, e := oneCertificate(files["issuer/server.crt"])
	if e != nil {
		return receipt, e
	}
	if auditlog.Digest(ca.Raw) != o.CAFingerprint || auditlog.Digest(leaf.Raw) != o.LeafFingerprint || !ca.IsCA || ca.CheckSignatureFrom(ca) != nil || leaf.CheckSignatureFrom(ca) != nil {
		return receipt, errors.New("original trust or certificate differs")
	}
	if _, e = tls.X509KeyPair(files["issuer/ca.pem"], files["issuer/ca.key"]); e != nil {
		return receipt, e
	}
	if _, e = tls.X509KeyPair(files["issuer/server.crt"], files["issuer/server.key"]); e != nil {
		return receipt, e
	}
	for _, n := range []string{"writer/ca.pem", "observer/ca.pem"} {
		c, e := oneCertificate(files[n])
		if e != nil || !bytes.Equal(c.Raw, ca.Raw) {
			return receipt, errors.New("service trust root differs")
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	phase = "configuration-links"
	var p activationConfiguration
	var writer, observer auditlog.Config
	var collector retentionConfiguration
	if auditlog.Decode(bytes.NewReader(files["activation-profile.json"]), &p) != nil || auditlog.Decode(bytes.NewReader(files["writer/config.json"]), &writer) != nil || auditlog.Decode(bytes.NewReader(files["observer/config.json"]), &observer) != nil || auditlog.Decode(bytes.NewReader(files["collector/config.json"]), &collector) != nil {
		return receipt, errors.New("unsupported configuration schema")
	}
	if p.Version != 1 || p.Context != o.SourceContext || p.Namespace != o.SourceNamespace || p.SourcePVCUID != o.SourcePVCUID || p.Witness.Stream != cp.Stream || p.Witness.PublicKey != o.PublicKey || p.Witness.PVCUID == "" || p.Witness.PVCUID == p.SourcePVCUID || p.Witness.LocalPort < 1024 || p.Witness.LocalPort > 65535 || p.Witness.RemotePort < 1 || p.Witness.RemotePort > 65535 || p.Collector.Port < 1024 || p.Collector.Port > 65535 || p.Collector.Port == p.Witness.LocalPort || p.Custody.Reviewed || p.Custody.Confirmed {
		return receipt, errors.New("activation profile binding or pre-enrollment gates differ")
	}
	name := regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	for _, value := range []string{p.Namespace, p.Witness.Namespace, p.Witness.Deployment, p.Witness.PVC} {
		if !name.MatchString(value) {
			return receipt, errors.New("invalid archived resource name")
		}
	}
	if p.Namespace == p.Witness.Namespace {
		return receipt, errors.New("staged source and witness namespaces must differ")
	}
	if !absoluteReference(p.Witness.Observer) || !absoluteReference(p.Collector.Data) || !absoluteReference(p.Custody.Selection) {
		return receipt, errors.New("absolute metadata references required")
	}
	base := filepath.Dir(filepath.Dir(p.Witness.Observer))
	if relative, e := filepath.Rel(base, p.Collector.Data); e != nil || relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return receipt, errors.New("collector custody must stay outside service configuration")
	}
	if p.Witness.Observer != filepath.Join(base, "observer/config.json") || p.Collector.Config != filepath.Join(base, "collector/config.json") || collector.WitnessConfig != p.Witness.Observer || collector.CredentialFile != filepath.Join(base, "collector/source-auditor.key") || collector.SourceURL != o.SourceURL || collector.CAFile != "" {
		return receipt, errors.New("collector links differ")
	}
	source, e := url.Parse(o.SourceURL)
	if e != nil || source.Scheme != "http" || net.ParseIP(source.Hostname()) == nil || !net.ParseIP(source.Hostname()).IsLoopback() || source.User != nil || source.RawQuery != "" || source.Fragment != "" || source.Path != "" || !collector.AllowLoopbackHTTP {
		return receipt, errors.New("qualified source is explicit loopback HTTP only")
	}
	credential := strings.TrimSpace(string(files["collector/source-auditor.key"]))
	if len(credential) < 16 || len(credential) > 4096 || strings.ContainsAny(credential, "\r\n\x00") {
		return receipt, errors.New("source credential shape differs")
	}
	for _, item := range []struct {
		cfg              auditlog.Config
		role, credential string
	}{{writer, "writer", "writer.key"}, {observer, "observer", "reader.key"}} {
		cfg := item.cfg
		origin, e := httpsOrigin(cfg.URL)
		if e != nil || cfg.AllowLoopbackHTTP || cfg.Stream != cp.Stream || cfg.PublicKey != o.PublicKey || cfg.TimeoutMS < 1 || cfg.TimeoutMS > 5000 {
			return receipt, errors.New("service origin or authority differs")
		}
		expectedCredential := filepath.Join(base, item.role, item.credential)
		if item.role == "writer" {
			expectedCredential = "/run/witness/writer.key"
			dns := p.Witness.Deployment + "." + p.Witness.Namespace + ".svc"
			if origin.Port() != strconv.Itoa(p.Witness.RemotePort) || origin.Hostname() != dns && origin.Hostname() != dns+".cluster.local" {
				return receipt, errors.New("writer port differs")
			}
		} else if origin.Hostname() != "127.0.0.1" || origin.Port() != strconv.Itoa(p.Witness.LocalPort) {
			return receipt, errors.New("observer endpoint differs")
		}
		if cfg.CredentialFile != expectedCredential || cfg.CAFile != filepath.Join(filepath.Dir(expectedCredential), "ca.pem") {
			return receipt, errors.New("service file references differ")
		}
		if _, e = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: origin.Hostname(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
			return receipt, e
		}
	}
	// Always validate the clone's literal-loopback hostname too, without disabling
	// certificate name verification or issuing a replacement certificate.
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
		return receipt, e
	}
	stage, e := os.MkdirTemp(filepath.Dir(o.Target), ".configuration-recovery-")
	if e != nil {
		return receipt, e
	}
	defer os.RemoveAll(stage)
	for _, name := range configurationNames {
		path := filepath.Join(stage, name)
		if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			return receipt, e
		}
		if e = privatefile.Write(path, files[name]); e != nil {
			return receipt, e
		}
	}
	// Validate the same shared budget rules as the collector, without loading
	// archived paths or importing the collector service into the witness.
	if _, e = retentionbudget.Normalize(collector.IntervalSeconds, collector.StaleSeconds, collector.MaxLagRecords, collector.MaxBytes); e != nil {
		return receipt, e
	}
	phase = "new-target"
	if e = os.Mkdir(o.Target, 0700); e != nil {
		return receipt, e
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(o.Target)
		}
	}()
	for _, name := range []string{"issuer", "writer", "observer", "collector", "activation-profile.json"} {
		if e = os.Rename(filepath.Join(stage, name), filepath.Join(o.Target, name)); e != nil {
			return receipt, e
		}
	}
	for _, dir := range []string{filepath.Join(o.Target, "issuer"), filepath.Join(o.Target, "writer"), filepath.Join(o.Target, "observer"), filepath.Join(o.Target, "collector"), o.Target, filepath.Dir(o.Target)} {
		f, e := os.Open(dir)
		if e != nil {
			return receipt, e
		}
		e = f.Sync()
		f.Close()
		if e != nil {
			return receipt, e
		}
	}
	ok = true
	return ConfigurationRecoveryReceipt{RecoveryReceipt: RecoveryReceipt{Version: 1, Verdict: "PASS", Sequence: cp.Sequence, ValidatedFiles: len(configurationNames)}, OriginalTLSAndConfiguration: true, CertificateExpires: leaf.NotAfter.UTC().Format(time.RFC3339)}, nil
}
