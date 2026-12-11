package control

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"example.com/soft-hsm/internal/p11"
	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

func uniqueJSON(raw []byte) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	var visit func(int) error
	visit = func(depth int) error {
		if depth > 16 {
			return errors.New("manifest nesting limit exceeded")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		if delimiter == '{' {
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return errors.New("duplicate manifest field")
				}
				seen[name] = true
				if err = visit(depth + 1); err != nil {
					return err
				}
			}
		} else if delimiter == '[' {
			for decoder.More() {
				if err = visit(depth + 1); err != nil {
					return err
				}
			}
		} else {
			return errors.New("invalid manifest delimiter")
		}
		_, err = decoder.Token()
		return err
	}
	if err := visit(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing manifest data")
	}
	return nil
}
func validPlatformApplications(names []string) bool {
	if len(names) == 0 || len(names) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, name := range names {
		if !identifier.MatchString(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}
func decodePlatformManifest(raw []byte) (PlatformManifest, error) {
	var m PlatformManifest
	if err := uniqueJSON(raw); err != nil {
		return m, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return m, errors.New("invalid platform manifest")
	}
	if m.Kind != "hsm-lab-platform" || (m.Format != 1 && m.Format != 2) || m.Engine != EngineVersion || m.OS != runtime.GOOS || m.Architecture != runtime.GOARCH || !digestString(m.ID) || !digestString(m.Schema) || m.AuditThrough < 0 {
		return m, errors.New("incompatible platform format, engine, architecture or schema identity")
	}
	if m.Format == 1 && (m.Audit != nil || m.BackupAuditID != 0) || m.Format == 2 && (m.Audit == nil || m.Audit.Profile != "witnessed-audit-v1" || !digestString(m.Audit.Stream) || !digestString(m.Audit.PublicKey) || m.BackupAuditID < 1 || m.BackupAuditID > m.AuditThrough || m.Audit.Sequence < 1 || !digestString(m.Audit.Head) || m.KeyPolicy != "") {
		return m, errors.New("invalid witnessed platform checkpoint")
	}
	if _, err := time.Parse(time.RFC3339Nano, m.Created); err != nil {
		return m, errors.New("invalid platform snapshot date")
	}
	if m.Partition != "" && (!identifier.MatchString(m.Partition) || !digestString(m.PartitionUID)) || m.Partition == "" && m.PartitionUID != "" {
		return m, errors.New("invalid platform partition identity")
	}
	if m.Partition != "" && !validPlatformApplications(m.Applications) || m.Partition == "" && len(m.Applications) != 0 {
		return m, errors.New("invalid partition application configuration")
	}
	if m.KeyPolicy != "" && (m.KeyPolicy != keyPolicyMode || m.Partition == "") {
		return m, errors.New("incompatible key-policy manifest")
	}
	if m.StatefulProfile != "" && (m.StatefulProfile != StatefulMode || m.Format != 2 || m.Audit == nil || m.Partition != "" || m.KeyPolicy != "") {
		return m, errors.New("invalid witnessed stateful profile")
	}
	if len(m.Files) == 0 || len(m.Files) > 20001 || len(m.Tokens) > 10000 {
		return m, errors.New("platform collection limit exceeded")
	}
	files := map[string]bool{}
	var total int64
	for _, entry := range m.Files {
		if !platformPath(entry.Path) || files[entry.Path] || entry.Size < 0 || entry.Size > platformLimit || !digestString(entry.SHA256) {
			return m, errors.New("invalid or duplicate platform file")
		}
		files[entry.Path] = true
		total += entry.Size
		if total > platformLimit-platformManifestLimit-(16<<20) {
			return m, errors.New("platform payload limit exceeded")
		}
	}
	if !files["management.sqlite"] {
		return m, errors.New("platform database missing")
	}
	tokens := map[string]bool{}
	for _, token := range m.Tokens {
		if !token.Initialized || token.Serial == "" || len(token.Serial) > 32 || tokens[token.Serial] || len(token.Label) > 32 {
			return m, errors.New("invalid platform token inventory")
		}
		tokens[token.Serial] = true
	}
	return m, nil
}
func extractPlatform(plain *os.File, stage string) (PlatformManifest, error) {
	var m PlatformManifest
	if _, err := plain.Seek(0, io.SeekStart); err != nil {
		return m, err
	}
	reader := tar.NewReader(plain)
	header, err := reader.Next()
	if err != nil || header.Name != "manifest.json" || header.Typeflag != tar.TypeReg || header.Size < 1 || header.Size > platformManifestLimit || len(header.PAXRecords) != 0 {
		return m, errors.New("platform manifest must be the first regular entry")
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		return m, err
	}
	m, err = decodePlatformManifest(raw)
	if err != nil {
		return m, err
	}
	expected := map[string]PlatformFile{}
	for _, entry := range m.Files {
		expected[entry.Path] = entry
	}
	for {
		h, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, errors.New("invalid platform archive")
		}
		entry, ok := expected[h.Name]
		if !ok || h.Typeflag != tar.TypeReg || h.Size != entry.Size || len(h.PAXRecords) != 0 || h.Linkname != "" {
			return m, errors.New("unexpected, duplicate or unsafe platform entry")
		}
		path := filepath.Join(stage, filepath.FromSlash(entry.Path))
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return m, err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return m, err
		}
		hash := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(f, hash), reader)
		syncErr := f.Sync()
		closeErr := f.Close()
		if copyErr != nil || syncErr != nil || closeErr != nil || n != entry.Size || hex.EncodeToString(hash.Sum(nil)) != entry.SHA256 {
			return m, errors.New("platform file integrity check failed")
		}
		delete(expected, h.Name)
	}
	if len(expected) != 0 {
		return m, errors.New("platform archive is incomplete")
	}
	var trailing [1]byte
	if n, err := plain.Read(trailing[:]); n != 0 || err != io.EOF {
		return m, errors.New("trailing platform archive payload")
	}
	if err = os.MkdirAll(filepath.Join(stage, "tokens"), 0700); err != nil {
		return m, err
	}
	return m, nil
}
func samePlatformTokens(actual, expected []p11.Token) bool {
	found := map[string]string{}
	for _, token := range actual {
		if token.Initialized {
			if _, exists := found[token.Serial]; exists {
				return false
			}
			found[token.Serial] = token.Label
		}
	}
	if len(found) != len(expected) {
		return false
	}
	for _, token := range expected {
		label, ok := found[token.Serial]
		if !ok || label != token.Label {
			return false
		}
	}
	return true
}
func RestorePlatform(options PlatformRestoreOptions) (PlatformReceipt, error) {
	if options.WitnessConfig != nil {
		return restoreWitnessedPlatform(options, validatePlatformEngine)
	}
	return restorePlatform(options, validatePlatformEngine)
}
func restorePlatform(options PlatformRestoreOptions, validate platformValidator) (receipt PlatformReceipt, err error) {
	if strings.ContainsAny(options.Target, "?\r\n") || !filepath.IsAbs(options.Target) || !filepath.IsAbs(options.Archive) || !filepath.IsAbs(options.IdentityFile) || !filepath.IsAbs(options.CredentialOutput) || !identifier.MatchString(options.Administrator) {
		return receipt, errors.New("absolute paths and a valid recovery administrator required")
	}
	if err = privatefile.Available(options.Target); err != nil {
		return receipt, errors.New("cold recovery requires a new nonexistent target directory")
	}
	if err = privateDirectory(filepath.Dir(options.Target)); err != nil {
		return receipt, err
	}
	// Keep credentials outside the engine/authority data directory.
	relative, e := filepath.Rel(options.Target, options.CredentialOutput)
	if e != nil || relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return receipt, errors.New("credential output must be outside recovered data")
	}
	if err = privatefile.Available(options.CredentialOutput); err != nil {
		return receipt, err
	}
	if err = privatefile.Available(options.CredentialOutput + ".pending.json"); err != nil {
		return receipt, err
	}
	keyRaw, e := privatefile.Read(options.IdentityFile)
	if e != nil {
		return receipt, errors.New("private age recovery identity required")
	}
	key, e := age.ParseX25519Identity(strings.TrimSpace(string(keyRaw)))
	if e != nil {
		return receipt, errors.New("invalid age recovery identity")
	}
	archive, e := regularFile(options.Archive)
	if e != nil {
		return receipt, e
	}
	defer archive.Close()
	info, e := archive.Stat()
	if e != nil || info.Size() > platformLimit+(1<<20) {
		return receipt, errors.New("encrypted platform archive exceeds size limit")
	}
	stage, e := os.MkdirTemp(filepath.Dir(options.Target), ".platform-restore-")
	if e != nil {
		return receipt, e
	}
	activated := false
	defer func() {
		if !activated {
			_ = os.RemoveAll(stage)
		}
	}()
	plain, e := os.CreateTemp(stage, ".authenticated-payload-")
	if e != nil {
		return receipt, e
	}
	defer plain.Close()
	hash := sha256.New()
	decrypted, e := age.Decrypt(io.TeeReader(archive, hash), key)
	if e != nil {
		return receipt, errors.New("platform archive cannot be decrypted")
	}
	n, e := io.Copy(plain, io.LimitReader(decrypted, platformLimit+1))
	if e != nil || n > platformLimit {
		return receipt, errors.New("platform authentication or size validation failed")
	}
	// The entire ciphertext is authenticated before parsing or activation.
	if e = plain.Sync(); e != nil {
		return receipt, e
	}
	manifest, e := extractPlatform(plain, stage)
	if e != nil {
		return receipt, e
	}
	plain.Close()
	if e = os.Remove(plain.Name()); e != nil {
		return receipt, e
	}
	digest, e := checkPlatformDB(filepath.Join(stage, "management.sqlite"), manifest.Partition != "", true)
	if e != nil || digest != manifest.Schema {
		return receipt, errors.New("platform schema or database integrity validation failed")
	}
	if manifest.Audit != nil {
		return receipt, errors.New("witnessed restore requires original witness configuration and complete independent journal")
	}
	if e = verifyRestorePartition(manifest, options.ExpectedPartition, options.ExpectedPartitionUID, false); e != nil {
		return receipt, e
	}
	s, e := Open(stage)
	if e != nil {
		return receipt, e
	}
	defer s.DB.Close()
	name, uid, e := partitionSettings(s.DB)
	if e != nil || name != manifest.Partition || uid != manifest.PartitionUID {
		return receipt, errors.New("database and manifest partition identities differ")
	}
	if name != "" {
		var raw string
		var applications []string
		if e = s.DB.QueryRow("SELECT value FROM settings WHERE name='partition_applications'").Scan(&raw); e != nil || json.Unmarshal([]byte(raw), &applications) != nil || strings.Join(applications, ",") != strings.Join(manifest.Applications, ",") {
			return receipt, errors.New("partition application configuration differs from manifest")
		}
	}
	if p2ModeFromDB(s.DB) != manifest.KeyPolicy {
		return receipt, errors.New("key policy and manifest differ")
	}
	if e = ValidatePolicy(s.Policy); e != nil {
		return receipt, e
	}
	var through int64
	if e = s.DB.QueryRow("SELECT COALESCE(MAX(id),0) FROM audit").Scan(&through); e != nil || through != manifest.AuditThrough {
		return receipt, errors.New("snapshot audit boundary differs from manifest")
	}
	selected, e := s.CredentialMetadata(options.Administrator)
	if e != nil || selected.Role != "administrator" || selected.Bootstrap || selected.ActivatedAt == nil || selected.RevokedAt != nil {
		return receipt, errors.New("select an existing nonrevoked individual administrator from this snapshot")
	}
	// Do not start a provider until every archive/schema/authority check has passed.
	inventory, e := validate(s, filepath.Join(stage, "tokens"))
	if e != nil || !samePlatformTokens(inventory, manifest.Tokens) {
		return receipt, errors.New("staged engine inventory differs from platform snapshot")
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return receipt, e
	}
	now := time.Now().Unix()
	for _, statement := range []string{"DELETE FROM settings WHERE name='scanner-authority-v1'", "DELETE FROM cookie_generations", "DELETE FROM cookies", "DELETE FROM credential_issues"} {
		if _, e = tx.Exec(statement); e != nil {
			tx.Rollback()
			return receipt, e
		}
	}
	if _, e = tx.Exec("UPDATE identity_lifecycle SET generation=generation+1,revoked_at=COALESCE(revoked_at,?)", now); e != nil {
		tx.Rollback()
		return receipt, e
	}
	if manifest.KeyPolicy != "" {
		if _, e = tx.Exec("UPDATE key_sign_grants SET generation=generation+1,revoked_at=COALESCE(revoked_at,strftime('%s','now'))"); e != nil {
			tx.Rollback()
			return receipt, e
		}
	}
	if manifest.Partition != "" {
		for _, statement := range []string{"UPDATE partition_memberships SET generation=generation+1,revoked_at=COALESCE(revoked_at,strftime('%s','now'))", "UPDATE application_assignments SET generation=generation+1,revoked_at=COALESCE(revoked_at,strftime('%s','now'))", "DELETE FROM application_lease_bindings"} {
			if _, e = tx.Exec(statement); e != nil {
				tx.Rollback()
				return receipt, e
			}
		}
		if _, e = tx.Exec("UPDATE application_grants SET state='revoked'"); e != nil {
			tx.Rollback()
			return receipt, e
		}
	}
	if e = tx.Commit(); e != nil {
		return receipt, e
	}
	audit, e := s.Intent("trusted-host-operator", "platform:cold-restore", "", 0)
	if e != nil {
		return receipt, e
	}
	if e = s.Complete(audit, "completed", 200, "snapshot "+manifest.ID+" validated; historical credentials/sessions/grants invalidated; activation pending"); e != nil {
		return receipt, e
	}
	if e = s.DB.Close(); e != nil {
		return receipt, e
	}
	// Move engine objects to the normal live layout before opening the daemon.
	if e = os.Mkdir(filepath.Join(stage, "live"), 0700); e != nil {
		return receipt, e
	}
	if e = os.Rename(filepath.Join(stage, "tokens"), filepath.Join(stage, "live", "tokens")); e != nil {
		return receipt, e
	}
	meta, e := RecoverManagement(stage, options.Administrator, options.CredentialOutput, 24*60*60)
	if e != nil {
		return receipt, e
	}
	// If activation fails, saved credentials refer only to private staged data that
	// is removed. Refuse overwriting outputs on retry; operators inspect the receipt.
	receipt = PlatformReceipt{StatefulProfile: manifest.StatefulProfile, ArchiveID: manifest.ID, ArchiveSHA256: hex.EncodeToString(hash.Sum(nil)), RecoveredAt: time.Now().UTC().Format(time.RFC3339Nano), Target: options.Target, Administrator: meta, Partition: manifest.Partition, PartitionUID: manifest.PartitionUID, Applications: manifest.Applications, KeyPolicy: manifest.KeyPolicy, SnapshotAuditThrough: manifest.AuditThrough, CredentialsInvalidated: true, SessionsInvalidated: true, GrantsRevoked: true}
	raw, e := json.MarshalIndent(receipt, "", "  ")
	if e != nil {
		return receipt, e
	}
	if e = privatefile.Write(filepath.Join(stage, "platform-recovery.json"), append(raw, '\n')); e != nil {
		return receipt, e
	}
	if e = syncPlatformTree(stage); e != nil {
		return receipt, e
	}
	// Atomically refuse replacement, including a target created after preflight.
	if e = activatePlatform(stage, options.Target); e != nil {
		return receipt, errors.New("exclusive cold activation failed; target must not exist")
	}

	activated = true
	if e = syncDirectory(filepath.Dir(options.Target)); e != nil {
		return receipt, errors.New("recovered store activated but directory sync failed; inspect receipt before retry")
	}
	return receipt, nil
}
func syncPlatformTree(root string) error {
	directories := []string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			directories = append(directories, path)
			return nil
		}
		f, e := os.OpenFile(path, os.O_RDWR, 0)
		if e != nil {
			return e
		}
		defer f.Close()
		return f.Sync()
	})
	if err != nil {
		return err
	}
	for i := len(directories) - 1; i >= 0; i-- {
		if err = syncDirectory(directories[i]); err != nil {
			return err
		}
	}
	return nil
}
