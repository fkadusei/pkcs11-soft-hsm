package control

// Full-platform archives are an offline, trusted-host recovery interface. They
// never replace a live store, and never reactivate credentials from a snapshot.
import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/p11"
	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

const platformLimit int64 = 256 << 20
const platformManifestLimit int64 = 4 << 20
const applicationGrantsSchema = "CREATE TABLE IF NOT EXISTS application_grants(name TEXT PRIMARY KEY,generation TEXT NOT NULL,expires INTEGER NOT NULL,state TEXT NOT NULL)"

type PlatformFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type PlatformAuditSnapshot struct {
	Profile   string `json:"profile"`
	Stream    string `json:"stream"`
	PublicKey string `json:"public_key"`
	Sequence  int64  `json:"sequence"`
	Head      string `json:"head"`
}
type PlatformManifest struct {
	StatefulProfile string                 `json:"stateful_profile,omitempty"`
	BackupAuditID   int64                  `json:"backup_audit_id,omitempty"`
	Audit           *PlatformAuditSnapshot `json:"audit,omitempty"`
	Kind            string                 `json:"kind"`
	Format          int                    `json:"format"`
	ID              string                 `json:"id"`
	Created         string                 `json:"created"`
	Engine          string                 `json:"engine"`
	OS              string                 `json:"os"`
	Architecture    string                 `json:"architecture"`
	Schema          string                 `json:"schema_sha256"`
	AuditThrough    int64                  `json:"audit_through"`
	Partition       string                 `json:"partition,omitempty"`
	PartitionUID    string                 `json:"partition_uid,omitempty"`
	Applications    []string               `json:"applications,omitempty"`
	KeyPolicy       string                 `json:"key_policy,omitempty"`
	Tokens          []p11.Token            `json:"tokens"`
	Files           []PlatformFile         `json:"files"`
}
type PlatformRestoreOptions struct {
	Archive              string
	IdentityFile         string
	Target               string
	Administrator        string
	CredentialOutput     string
	WitnessConfig        *auditlog.Config
	AuditJournal         string
	ExpectedPartition    string
	ExpectedPartitionUID string
}
type PlatformReceipt struct {
	StatefulProfile        string             `json:"stateful_profile,omitempty"`
	AuditStream            string             `json:"audit_stream,omitempty"`
	AuditRestoredThrough   int64              `json:"audit_restored_through,omitempty"`
	ArchiveID              string             `json:"archive_id"`
	ArchiveSHA256          string             `json:"archive_sha256"`
	RecoveredAt            string             `json:"recovered_at"`
	Target                 string             `json:"target"`
	Administrator          CredentialMetadata `json:"administrator"`
	Partition              string             `json:"partition,omitempty"`
	PartitionUID           string             `json:"partition_uid,omitempty"`
	Applications           []string           `json:"applications,omitempty"`
	KeyPolicy              string             `json:"key_policy,omitempty"`
	SnapshotAuditThrough   int64              `json:"snapshot_audit_through"`
	CredentialsInvalidated bool               `json:"credentials_invalidated"`
	SessionsInvalidated    bool               `json:"sessions_invalidated"`
	GrantsRevoked          bool               `json:"grants_revoked"`
}

type platformValidator func(*Store, string) ([]p11.Token, error)

func regularFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("regular nonsymlink file required")
	}
	return f, nil
}
func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func privateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("real existing directory required")
	}
	return nil
}
func sqliteRead(path string, immutable bool) (*sql.DB, error) {
	query := "mode=ro&_query_only=1&_busy_timeout=5000&_foreign_keys=on"
	if immutable {
		query += "&immutable=1"
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: query}
	db, err := sql.Open("sqlite3", u.String())
	if err == nil {
		db.SetMaxOpenConns(1)
		err = db.Ping()
	}
	if err != nil && db != nil {
		db.Close()
	}
	return db, err
}
func normalizedSchema(db *sql.DB) (map[string]string, string, error) {
	rows, err := db.Query("SELECT type,name,tbl_name,COALESCE(sql,'') FROM sqlite_master ORDER BY type,name")
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	entries := map[string]string{}
	hash := sha256.New()
	n := 0
	for rows.Next() {
		var kind, name, table, text string
		if err = rows.Scan(&kind, &name, &table, &text); err != nil {
			return nil, "", err
		}
		n++
		if n > 100 {
			return nil, "", errors.New("too many schema objects")
		}
		if kind != "table" && kind != "index" {
			return nil, "", errors.New("unsupported database schema object")
		}
		// SQL is compared with the compiled schema, not executed as a migration.
		text = strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, text)
		value := kind + ":" + table + ":" + text
		entries[kind+":"+name] = value
		fmt.Fprintln(hash, kind, name, value)
	}
	return entries, hex.EncodeToString(hash.Sum(nil)), rows.Err()
}
func checkPlatformDB(path string, partition bool, immutable bool) (string, error) {
	file, err := regularFile(path)
	if err != nil {
		return "", err
	}
	file.Close()
	db, err := sqliteRead(path, immutable)
	if err != nil {
		return "", errors.New("cannot read platform database")
	}
	defer db.Close()
	actual, digest, err := normalizedSchema(db)
	if err != nil {
		return "", err
	}
	temporary, err := os.MkdirTemp("", "hsm-schema-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(temporary)
	reference, err := Open(temporary)
	if err != nil {
		return "", err
	}
	defer reference.DB.Close()
	if partition {
		if _, err = reference.DB.Exec(applicationGrantsSchema + ";" + membershipSchema); err != nil {
			return "", err
		}
	}
	if _, exists := actual["table:logical_keys"]; exists {
		if !partition {
			return "", errors.New("key policy requires a private partition")
		}
		if _, err = reference.DB.Exec(keyPolicySchema); err != nil {
			return "", err
		}
	}
	if _, witnessed := actual["table:audit_trail_identity"]; witnessed {
		if _, err = reference.DB.Exec(auditTrailSchema); err != nil {
			return "", err
		}
		if _, enrolled := actual["table:audit_enrollment"]; enrolled {
			if _, err = reference.DB.Exec(auditEnrollmentSchema); err != nil {
				return "", err
			}
		}
	}
	expected, _, err := normalizedSchema(reference.DB)
	if err != nil {
		return "", err
	}
	if len(actual) != len(expected) {
		return "", errors.New("platform database schema is incompatible")
	}
	for key, value := range expected {
		if actual[key] != value {
			return "", errors.New("platform database schema is incompatible")
		}
	}
	var status string
	if err = db.QueryRow("PRAGMA quick_check").Scan(&status); err != nil || status != "ok" {
		return "", errors.New("platform database integrity check failed")
	}
	foreign, err := db.Query("PRAGMA foreign_key_check")
	if err != nil {
		return "", err
	}
	bad := foreign.Next()
	err = foreign.Err()
	foreign.Close()
	if bad || err != nil {
		return "", errors.New("platform database foreign-key check failed")
	}
	return digest, nil
}
func partitionSettings(db *sql.DB) (string, string, error) {
	values := map[string]string{}
	rows, err := db.Query("SELECT name,value FROM settings WHERE name IN ('partition_id','partition_uid')")
	if err != nil {
		return "", "", err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err = rows.Scan(&k, &v); err != nil {
			return "", "", err
		}
		values[k] = v
	}
	name, uid := values["partition_id"], values["partition_uid"]
	if name != "" && (!identifier.MatchString(name) || !digestString(uid)) || name == "" && uid != "" {
		return "", "", errors.New("invalid partition binding")
	}
	return name, uid, rows.Err()
}
func digestString(value string) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == 32 && strings.ToLower(value) == value
}
func platformPath(path string) bool {
	if path == "management.sqlite" {
		return true
	}
	if len(path) > 250 || strings.Contains(path, "\\") || filepath.ToSlash(filepath.Clean(path)) != path {
		return false
	}
	parts := strings.Split(path, "/")
	if len(parts) != 3 || parts[0] != "tokens" {
		return false
	}
	for _, part := range parts[1:] {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}
func describePlatformFile(root, path string) (PlatformFile, error) {
	var entry PlatformFile
	if !platformPath(path) {
		return entry, errors.New("unsupported platform archive path")
	}
	f, err := regularFile(filepath.Join(root, filepath.FromSlash(path)))
	if err != nil {
		return entry, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < 0 || info.Size() > platformLimit {
		return entry, errors.New("platform file exceeds size limit")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, platformLimit+1))
	if err != nil || n != info.Size() {
		return entry, errors.New("platform file changed or cannot be read")
	}
	return PlatformFile{Path: path, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}
func archivePlatform(root, output, recipient string, m PlatformManifest) error {
	if err := privatefile.Available(output); err != nil {
		return err
	}
	r, err := age.ParseX25519Recipient(strings.TrimSpace(recipient))
	if err != nil {
		return errors.New("invalid age X25519 recipient")
	}
	temp, err := os.CreateTemp(filepath.Dir(output), ".platform-encrypted-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	encrypted, err := age.Encrypt(temp, r)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(encrypted)
	raw, err := json.Marshal(m)
	if err != nil || int64(len(raw)) > platformManifestLimit {
		return errors.New("platform manifest too large")
	}
	if err = tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(raw)), Format: tar.FormatUSTAR}); err != nil {
		return err
	}
	if _, err = tw.Write(raw); err != nil {
		return err
	}
	for _, entry := range m.Files {
		f, err := regularFile(filepath.Join(root, filepath.FromSlash(entry.Path)))
		if err != nil {
			return err
		}
		if err = tw.WriteHeader(&tar.Header{Name: entry.Path, Mode: 0600, Size: entry.Size, Format: tar.FormatUSTAR}); err != nil {
			f.Close()
			return err
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(tw, h), io.LimitReader(f, entry.Size+1))
		f.Close()
		if copyErr != nil || n != entry.Size || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
			return errors.New("platform file changed during backup")
		}
	}
	if err = tw.Close(); err != nil {
		return err
	}
	if err = encrypted.Close(); err != nil {
		return err
	}
	if err = temp.Sync(); err != nil {
		return err
	}
	if err = temp.Close(); err != nil {
		return err
	}
	// Same-directory link publishes without replacing a concurrent existing output.
	if err = os.Link(temp.Name(), output); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(output))
}
func BackupPlatform(dir, recipient, output string) (PlatformManifest, error) {
	return backupPlatform(dir, recipient, output, validatePlatformEngine)
}
func BackupPlatformWithAudit(dir, recipient, output string, config *auditlog.Config) (PlatformManifest, error) {
	return backupPlatformWithAudit(dir, recipient, output, validatePlatformEngine, config)
}
func backupPlatform(dir, recipient, output string, validate platformValidator) (PlatformManifest, error) {
	return backupPlatformWithAudit(dir, recipient, output, validate, nil)
}
func backupPlatformWithAudit(dir, recipient, output string, validate platformValidator, config *auditlog.Config) (manifest PlatformManifest, err error) {
	if !filepath.IsAbs(dir) || !filepath.IsAbs(output) || strings.ContainsAny(dir, "?\r\n") {
		return manifest, errors.New("absolute data and output paths required")
	}
	relative, e := filepath.Rel(dir, output)
	if e != nil || relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return manifest, errors.New("encrypted output must be outside the source data directory")
	}
	if err = privateDirectory(dir); err != nil {
		return manifest, err
	}
	if err = privatefile.Available(output); err != nil {
		return manifest, err
	}
	if _, e := age.ParseX25519Recipient(strings.TrimSpace(recipient)); e != nil {
		return manifest, errors.New("invalid age recipient")
	}
	// Never create an empty source DB, or capture an interrupted token activation.
	if _, e := os.Lstat(filepath.Join(dir, "live", "tokens.previous")); !os.IsNotExist(e) {
		return manifest, errors.New("unfinished token restore requires operator review")
	}
	sourceDB := filepath.Join(dir, "management.sqlite")
	f, e := regularFile(sourceDB)
	if e != nil {
		return manifest, e
	}
	f.Close()
	lock, e := LockData(dir)
	if e != nil {
		return manifest, e
	}
	defer lock.Close()
	read, e := sqliteRead(sourceDB, false)
	if e != nil {
		return manifest, e
	}
	var partitionTable int
	e = read.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='application_grants'").Scan(&partitionTable)
	read.Close()
	if e != nil {
		return manifest, e
	}
	if _, e = checkPlatformDB(sourceDB, partitionTable == 1, false); e != nil {
		return manifest, e
	}
	read, e = sqliteRead(sourceDB, false)
	if e != nil {
		return manifest, e
	}
	name, uid, e := partitionSettings(read)
	if e == nil && config != nil {
		_, _, _, e = witnessedPartitionScope(read)
	}
	read.Close()
	if e != nil {
		return manifest, e
	}

	if (name != "") != (partitionTable == 1) {
		return manifest, errors.New("partition schema and binding differ")
	}
	s, e := OpenWithAudit(dir, config)
	if e != nil {
		return manifest, e
	}
	defer s.DB.Close()
	if e = ValidatePolicy(s.Policy); e != nil {
		return manifest, e
	}
	var administrators int
	if e = s.DB.QueryRow("SELECT COUNT(*) FROM identities i JOIN identity_lifecycle l ON i.name=l.name WHERE i.role='administrator' AND l.bootstrap=0 AND l.activated_at IS NOT NULL AND l.revoked_at IS NULL").Scan(&administrators); e != nil || administrators == 0 {
		return manifest, errors.New("complete individual administrator onboarding before full-platform backup")
	}
	id, e := s.Intent("trusted-host-operator", "platform:backup", "", 0)
	if e != nil {
		return manifest, e
	}
	defer func() {
		if err != nil {
			_ = s.Complete(id, "completed", 500, "platform backup failed; output may require inspection")
		}
	}()
	tokens, e := validate(s, filepath.Join(dir, "live", "tokens"))
	if e != nil {
		return manifest, e
	}
	staging, e := os.MkdirTemp(dir, ".platform-backup-")
	if e != nil {
		return manifest, e
	}
	defer os.RemoveAll(staging)
	snapshot := filepath.Join(staging, "management.sqlite")
	if _, e = s.DB.Exec("VACUUM INTO ?", snapshot); e != nil {
		return manifest, errors.New("consistent SQLite snapshot failed")
	}
	if e = os.Chmod(snapshot, 0600); e != nil {
		return manifest, e
	}
	schema, e := checkPlatformDB(snapshot, name != "", true)
	if e != nil {
		return manifest, e
	}
	manifest = PlatformManifest{Kind: "hsm-lab-platform", Format: 1, Created: time.Now().UTC().Format(time.RFC3339Nano), Engine: EngineVersion, OS: runtime.GOOS, Architecture: runtime.GOARCH, Schema: schema, Partition: name, PartitionUID: uid, Tokens: []p11.Token{}}
	if name != "" {
		var raw string
		if e = s.DB.QueryRow("SELECT value FROM settings WHERE name='partition_applications'").Scan(&raw); e != nil || json.Unmarshal([]byte(raw), &manifest.Applications) != nil || !validPlatformApplications(manifest.Applications) {
			return manifest, errors.New("partition application configuration missing; start the current partition version before backup")
		}
	}
	manifest.KeyPolicy = p2ModeFromDB(s.DB)
	_ = s.DB.QueryRow("SELECT value FROM settings WHERE name='stateful_profile'").Scan(&manifest.StatefulProfile)
	if e = s.verifyStatefulBinding(manifest.StatefulProfile); e != nil {
		return manifest, e
	}
	if manifest.StatefulProfile != "" && s.auditClient == nil {
		return manifest, errors.New("stateful backups require their original witness")
	}
	if manifest.KeyPolicy != "" && manifest.KeyPolicy != keyPolicyMode {
		return manifest, errors.New("incompatible key policy")
	}
	if s.auditClient != nil {
		if e = verifyPartitionBinding(s.DB, manifest); e != nil {
			return manifest, e
		}
		manifest.Format = 2
		manifest.BackupAuditID = id
		manifest.Audit = &PlatformAuditSnapshot{Profile: auditlog.Profile, Stream: config.Stream, PublicKey: config.PublicKey}
		db, e := sqliteRead(snapshot, true)
		if e != nil {
			return manifest, e
		}
		e = db.QueryRow("SELECT sequence,hash FROM audit_trail ORDER BY sequence DESC LIMIT 1").Scan(&manifest.Audit.Sequence, &manifest.Audit.Head)
		db.Close()
		if e != nil {
			return manifest, e
		}
	}
	manifest.ID, e = RandomSecret()
	if e != nil {
		return manifest, e
	}
	for _, token := range tokens {
		if token.Initialized {
			manifest.Tokens = append(manifest.Tokens, token)
		}
	}
	db, e := sqliteRead(snapshot, true)
	if e != nil {
		return manifest, e
	}
	e = db.QueryRow("SELECT COALESCE(MAX(id),0) FROM audit").Scan(&manifest.AuditThrough)
	db.Close()
	if e != nil {
		return manifest, e
	}
	// Copy only engine objects; credentials, bootstrap files, locks and configs are excluded.
	tokenRoot := filepath.Join(dir, "live", "tokens")
	if e = privateDirectory(tokenRoot); e != nil {
		return manifest, e
	}
	if e = os.Mkdir(filepath.Join(staging, "tokens"), 0700); e != nil {
		return manifest, e
	}
	paths := []string{"management.sqlite"}
	var total int64
	e = filepath.WalkDir(tokenRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("symlink in token store")
		}
		if d.IsDir() {
			return nil
		}
		relative, e := filepath.Rel(tokenRoot, path)
		if e != nil {
			return e
		}
		relative = "tokens/" + filepath.ToSlash(relative)
		if !platformPath(relative) {
			return errors.New("unsupported engine object layout")
		}
		if len(paths) >= 20001 {
			return errors.New("too many platform files")
		}
		destination := filepath.Join(staging, filepath.FromSlash(relative))
		if e = os.MkdirAll(filepath.Dir(destination), 0700); e != nil {
			return e
		}
		in, e := regularFile(path)
		if e != nil {
			return e
		}
		defer in.Close()
		out, e := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		n, copyErr := io.Copy(out, io.LimitReader(in, platformLimit-total+1))
		closeErr := out.Close()
		total += n
		if copyErr != nil || closeErr != nil || total > platformLimit {
			return errors.New("platform store exceeds backup limit or cannot be read")
		}
		paths = append(paths, relative)
		return nil
	})
	if e != nil {
		return manifest, e
	}
	sort.Strings(paths)
	total = 0
	for _, path := range paths {
		entry, e := describePlatformFile(staging, path)
		if e != nil {
			return manifest, e
		}
		total += entry.Size
		if total > platformLimit-platformManifestLimit-(16<<20) {
			return manifest, errors.New("platform archive exceeds lab limit")
		}
		manifest.Files = append(manifest.Files, entry)
	}
	if raw, e := json.Marshal(manifest); e != nil {
		return manifest, e
	} else if _, e = decodePlatformManifest(raw); e != nil {
		return manifest, e
	}
	if e = archivePlatform(staging, output, recipient, manifest); e != nil {
		return manifest, e
	}
	publication := "encrypted platform archive " + manifest.ID + " published"
	if manifest.Audit != nil {
		file, err := regularFile(output)
		if err != nil {
			return manifest, errors.New("archive published but publication hash unavailable; retain source state")
		}
		digest := sha256.New()
		_, err = io.Copy(digest, file)
		file.Close()
		if err != nil {
			return manifest, err
		}
		publication += " sha256 " + hex.EncodeToString(digest.Sum(nil))
	}
	if e = s.Complete(id, "completed", 200, publication); e != nil {
		return manifest, errors.New("archive published but source audit completion failed; inspect before retry")
	}
	return manifest, nil
}

// validatePlatformEngine uses the regular policy gateway in a private offline
// broker. No application endpoint or direct-engine fallback is opened.
func validatePlatformEngine(s *Store, tokenDir string) ([]p11.Token, error) {
	temporary, err := os.MkdirTemp("", "hsm-platform-check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temporary)
	config := filepath.Join(temporary, "softhsm2.conf")
	if strings.ContainsAny(tokenDir, "\r\n") {
		return nil, errors.New("invalid token directory")
	}
	if err = os.WriteFile(config, []byte("directories.tokendir = "+tokenDir+"\nobjectstore.backend = file\nobjectstore.umask = 0077\nlog.level = ERROR\nlibrary.reset_on_fork = true\n"), 0600); err != nil {
		return nil, err
	}
	listener, err := s.ServePolicy(filepath.Join(temporary, "policy.sock"))
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	// Exercises are restored unchanged; disable them only in this private inventory broker.
	faults := s.Faults
	s.Faults = Faults{}
	defer func() { s.Faults = faults }()
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "worker")
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if !strings.HasPrefix(key, "HSM_") && key != "SOFTHSM2_CONF" {
			cmd.Env = append(cmd.Env, value)
		}
	}
	cmd.Env = append(cmd.Env, "HSM_CALLER=management", "HSM_MODULE=/opt/hsm/libhsm-gateway.so", "HSM_ENGINE=/opt/softhsm/lib/softhsm/libsofthsm2.so", "HSM_POLICY_SOCKET="+filepath.Join(temporary, "policy.sock"), "SOFTHSM2_CONF="+config)
	cmd.Stdin = strings.NewReader(`{"action":"tokens"}`)
	raw, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, errors.New("offline gateway inventory timed out; inspect helper before retry")
	}
	if err != nil {
		return nil, errors.New("offline gateway inventory worker unavailable")
	}
	var reply struct {
		Data  []p11.Token `json:"data"`
		Error string      `json:"error"`
	}
	if json.Unmarshal(raw, &reply) != nil || reply.Error != "" || reply.Data == nil {
		return nil, errors.New("offline gateway rejected engine inventory")
	}
	return reply.Data, nil
}
