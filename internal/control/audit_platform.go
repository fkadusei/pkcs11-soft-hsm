package control

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/p11"
	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

const auditRecoveryPending = "audit-platform-recovery.pending.json"

type auditRecoveryPlan struct {
	Version          int                 `json:"version"`
	ID               string              `json:"id"`
	Manifest         PlatformManifest    `json:"manifest"`
	ArchiveSHA256    string              `json:"archive_sha256"`
	JournalHead      auditlog.Checkpoint `json:"journal_head"`
	Administrator    string              `json:"administrator"`
	CredentialOutput string              `json:"credential_output"`
}

func verifySnapshotAudit(s *Store, m PlatformManifest, config *auditlog.Config) (*auditlog.Client, error) {
	if e := s.verifyStatefulBinding(m.StatefulProfile); e != nil {
		return nil, e
	}
	if m.Format != 2 || m.Audit == nil || config == nil || m.Audit.Stream != config.Stream || m.Audit.PublicKey != config.PublicKey {
		return nil, errors.New("matching original witness configuration and supported witnessed snapshot required")
	}
	if e := verifyPartitionBinding(s.DB, m); e != nil {
		return nil, e
	}
	client, e := auditlog.NewClient(*config)
	if e != nil {
		return nil, e
	}
	var profile, stream, pin, head string
	var sequence int64
	if e = s.DB.QueryRow("SELECT profile,stream,public_key FROM audit_trail_identity WHERE id=1").Scan(&profile, &stream, &pin); e != nil {
		return nil, e
	}
	if e = s.DB.QueryRow("SELECT sequence,hash FROM audit_trail ORDER BY sequence DESC LIMIT 1").Scan(&sequence, &head); e != nil {
		return nil, e
	}
	if profile != m.Audit.Profile || stream != m.Audit.Stream || pin != m.Audit.PublicKey || sequence != m.Audit.Sequence || head != m.Audit.Head {
		return nil, errors.New("snapshot witness binding differs from manifest")
	}
	s.auditClient = client
	if e = s.verifyAuditTrailLocked(); e != nil {
		s.auditClient = nil
		return nil, e
	}
	s.auditClient = nil
	return client, nil
}
func importRecoveryJournal(s *Store, path string, m PlatformManifest, client *auditlog.Client, archiveDigest string) (auditlog.Checkpoint, error) {
	var empty auditlog.Checkpoint
	file, e := regularFile(path)
	if e != nil {
		return empty, e
	}
	defer file.Close()
	info, e := file.Stat()
	if e != nil || info.Mode().Perm()&0077 != 0 || info.Size() > platformLimit {
		return empty, errors.New("complete private audit journal within recovery size limit required")
	}
	head, e := client.Head()
	if e != nil {
		return empty, e
	}
	anchor := auditlog.Checkpoint{Version: 1, Stream: m.Audit.Stream, Sequence: m.Audit.Sequence, Head: m.Audit.Head}
	if _, e = auditlog.VerifyExportWithAnchor(file, head, &anchor); e != nil {
		return empty, e
	}
	if _, e = file.Seek(0, io.SeekStart); e != nil {
		return empty, e
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if m.KeyPolicy == keyPolicyMode {
		// Rebuild attribution from the independently verified event bodies. A
		// snapshot mapping cannot survive replacing its parent audit rows.
		if _, e = tx.Exec("DELETE FROM key_operation_audit"); e != nil {
			return empty, e
		}
	}
	if _, e = tx.Exec("DELETE FROM audit_trail;DELETE FROM audit;"); e != nil {
		return empty, e
	}
	publicationVerified := false
	keyAudit := map[int64]string{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 8192), 1<<20)
	for scanner.Scan() {
		var record auditlog.Record
		if e = auditlog.Decode(bytes.NewReader(scanner.Bytes()), &record); e != nil {
			return empty, e
		}
		event := record.Event
		if m.KeyPolicy == keyPolicyMode {
			if record.Sequence > m.Audit.Sequence && (event.Function == "management:POST /api/v1/key-policy/keys" || event.Function == "management:DELETE /api/v1/key-policy/keys/{id}") {
				return empty, errors.New("post-snapshot P2 key creation or retirement requires a newer encrypted archive")
			}
			if record.Kind == "intent" && (event.LogicalKeyID != "" || event.LogicalKeyEpoch != "") {
				return empty, errors.New("P2 intent carries unexpected key attribution")
			}
			if event.LogicalKeyID != "" {
				if !digestString(event.LogicalKeyID) {
					return empty, errors.New("invalid P2 logical-key attribution")
				}
				var exists int
				if e = tx.QueryRow("SELECT COUNT(*) FROM logical_keys WHERE id=?", event.LogicalKeyID).Scan(&exists); e != nil || exists != 1 {
					return empty, errors.New("journal names a key absent from the authenticated snapshot")
				}
				if old := keyAudit[event.ID]; old != "" && old != event.LogicalKeyID {
					return empty, errors.New("P2 audit attribution changed within one event")
				}
			}
		} else if event.LogicalKeyID != "" || event.LogicalKeyEpoch != "" {
			return empty, errors.New("P2 attribution without a bound P2 snapshot")
		}
		if record.Kind == "completion" && event.ID == m.BackupAuditID && event.Function == "platform:backup" && event.Status == "completed" && event.RV == 200 && event.Reason == "encrypted platform archive "+m.ID+" published sha256 "+archiveDigest {
			publicationVerified = true
		}
		_, e = tx.Exec(`INSERT INTO audit(id,at,actor,function,token,mechanism,status,rv,reason,executed) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET at=excluded.at,actor=excluded.actor,function=excluded.function,token=excluded.token,mechanism=excluded.mechanism,status=excluded.status,rv=excluded.rv,reason=excluded.reason,executed=excluded.executed`, event.ID, event.At, event.Actor, event.Function, event.Token, event.Mechanism, event.Status, event.RV, event.Reason, event.Executed)
		if e != nil {
			return empty, e
		}
		if event.LogicalKeyID != "" && keyAudit[event.ID] == "" {
			if _, e = tx.Exec("INSERT INTO key_operation_audit(audit_id,key_id,epoch) VALUES(?,?,?)", event.ID, event.LogicalKeyID, event.LogicalKeyEpoch); e != nil {
				return empty, e
			}
			keyAudit[event.ID] = event.LogicalKeyID
		}
		raw, _ := json.Marshal(record)
		if _, e = tx.Exec("INSERT INTO audit_trail VALUES(?,?,?,?)", record.Sequence, event.ID, record.Hash, string(raw)); e != nil {
			return empty, e
		}
	}
	if !publicationVerified {
		return empty, errors.New("archive lacks a matching witnessed ciphertext publication record")
	}
	if e = scanner.Err(); e != nil {
		return empty, e
	}
	if _, e = tx.Exec("UPDATE audit_trail_identity SET acknowledged=? WHERE id=1", head.Sequence); e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	s.auditClient = client
	if e = s.verifyAuditTrailLocked(); e != nil {
		s.auditClient = nil
		return empty, e
	}
	s.auditClient = nil
	// Re-read the imported tail rather than trusting a file changed between passes.
	var sequence int64
	var tail string
	if e = s.DB.QueryRow("SELECT sequence,hash FROM audit_trail ORDER BY sequence DESC LIMIT 1").Scan(&sequence, &tail); e != nil {
		return empty, e
	}
	if sequence != head.Sequence || tail != head.Head {
		return empty, errors.New("journal changed while importing")
	}
	return head, nil
}
func revokeSnapshotAccess(s *Store) error {
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	for _, statement := range []string{"DELETE FROM settings WHERE name='scanner-authority-v1'", "DELETE FROM cookie_generations", "DELETE FROM cookies", "DELETE FROM credential_issues"} {
		if _, e = tx.Exec(statement); e != nil {
			return e
		}
	}
	var partition int
	if e = tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='application_grants'").Scan(&partition); e != nil {
		return e
	}
	if partition != 0 {
		for _, statement := range []string{"UPDATE partition_memberships SET generation=generation+1,revoked_at=COALESCE(revoked_at,strftime('%s','now'))", "UPDATE application_assignments SET generation=generation+1,revoked_at=COALESCE(revoked_at,strftime('%s','now'))", "DELETE FROM application_lease_bindings", "UPDATE application_grants SET state='revoked'"} {
			if _, e = tx.Exec(statement); e != nil {
				return e
			}
		}
	}
	var keyMode string
	if e = tx.QueryRow("SELECT value FROM settings WHERE name='key_policy'").Scan(&keyMode); e != nil && e != sql.ErrNoRows {
		return e
	}
	if keyMode != "" && keyMode != keyPolicyMode {
		return errors.New("incompatible recovered key policy")
	}
	if keyMode == keyPolicyMode {
		if _, e = tx.Exec("UPDATE key_sign_grants SET generation=generation+1,revoked_at=COALESCE(revoked_at,strftime('%s','now'))"); e != nil {
			return e
		}
	}
	if _, e = tx.Exec("UPDATE identity_lifecycle SET generation=generation+1,revoked_at=COALESCE(revoked_at,?)", time.Now().Unix()); e != nil {
		return e
	}
	return tx.Commit()
}
func validateWitnessedInventory(s *Store, path string, validate platformValidator) ([]p11.Token, error) {
	// Inventory preparation is local, isolated and explicitly outside the retained operation stream.
	dir, e := os.MkdirTemp("", "hsm-audit-inventory-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(dir)
	shadow, e := Open(dir)
	if e != nil {
		return nil, e
	}
	defer shadow.DB.Close()
	shadow.Policy = s.Policy
	return validate(shadow, path)
}

func restoreWitnessedPlatform(options PlatformRestoreOptions, validate platformValidator) (receipt PlatformReceipt, err error) {
	if options.WitnessConfig == nil || !filepath.IsAbs(options.Target) || !filepath.IsAbs(options.Archive) || !filepath.IsAbs(options.IdentityFile) || !filepath.IsAbs(options.AuditJournal) || !identifier.MatchString(options.Administrator) || strings.ContainsAny(options.Target, "?\r\n") {
		return receipt, errors.New("absolute recovery paths, original witness and complete independent journal required")
	}
	if err = privatefile.Available(options.Target); err != nil {
		return receipt, errors.New("witnessed recovery requires a new nonexistent target")
	}
	if err = privateDirectory(filepath.Dir(options.Target)); err != nil {
		return receipt, err
	}
	if err = validRecoveryOutput(options.Target, options.CredentialOutput); err != nil {
		return receipt, err
	}
	if err = privatefile.Available(options.CredentialOutput); err != nil {
		return receipt, err
	}
	if err = privatefile.Available(options.CredentialOutput + ".pending.json"); err != nil {
		return receipt, err
	}
	identity, e := privatefile.Read(options.IdentityFile)
	if e != nil {
		return receipt, errors.New("private age recovery identity required")
	}
	key, e := age.ParseX25519Identity(strings.TrimSpace(string(identity)))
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
		return receipt, errors.New("encrypted archive exceeds recovery limit")
	}
	stage, e := os.MkdirTemp(filepath.Dir(options.Target), ".witnessed-restore-")
	if e != nil {
		return receipt, e
	}
	published := false
	defer func() {
		if !published {
			os.RemoveAll(stage)
		}
	}()
	plain, e := os.CreateTemp(stage, ".authenticated-")
	if e != nil {
		return receipt, e
	}
	defer plain.Close()
	archiveHash := sha256.New()
	decrypted, e := age.Decrypt(io.TeeReader(archive, archiveHash), key)
	if e != nil {
		return receipt, errors.New("archive decryption failed")
	}
	n, e := io.Copy(plain, io.LimitReader(decrypted, platformLimit+1))
	if e != nil || n > platformLimit {
		return receipt, errors.New("archive authentication or size validation failed")
	}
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
	if e = verifyRestorePartition(manifest, options.ExpectedPartition, options.ExpectedPartitionUID, true); e != nil {
		return receipt, e
	}
	digest, e := checkPlatformDB(filepath.Join(stage, "management.sqlite"), manifest.Partition != "", true)
	if e != nil || digest != manifest.Schema {
		return receipt, errors.New("platform schema or database integrity validation failed")
	}
	s, e := openStore(stage, nil, true)
	if e != nil {
		return receipt, e
	}
	defer s.DB.Close()
	client, e := verifySnapshotAudit(s, manifest, options.WitnessConfig)
	if e != nil {
		return receipt, e
	}
	var through int64
	if e = s.DB.QueryRow("SELECT COALESCE(MAX(id),0) FROM audit").Scan(&through); e != nil || through != manifest.AuditThrough {
		return receipt, errors.New("snapshot audit boundary differs from manifest")
	}
	selected, e := s.CredentialMetadata(options.Administrator)
	if e != nil || selected.Role != "administrator" || selected.Bootstrap || selected.ActivatedAt == nil || selected.RevokedAt != nil {
		return receipt, errors.New("select an existing individual snapshot administrator for explicit recovery authorization")
	}
	inventory, e := validateWitnessedInventory(s, filepath.Join(stage, "tokens"), validate)
	if e != nil || !samePlatformTokens(inventory, manifest.Tokens) {
		return receipt, errors.New("staged engine inventory differs from snapshot")
	}
	head, e := importRecoveryJournal(s, options.AuditJournal, manifest, client, hex.EncodeToString(archiveHash.Sum(nil)))
	if e != nil {
		return receipt, e
	}
	if e = ValidatePolicy(s.Policy); e != nil {
		return receipt, e
	}
	if e = revokeSnapshotAccess(s); e != nil {
		return receipt, e
	}
	planID, e := RandomSecret()
	if e != nil {
		return receipt, e
	}
	plan := auditRecoveryPlan{Version: 1, ID: planID, Manifest: manifest, ArchiveSHA256: hex.EncodeToString(archiveHash.Sum(nil)), JournalHead: head, Administrator: options.Administrator, CredentialOutput: options.CredentialOutput}
	encoded, e := json.Marshal(plan)
	if e != nil {
		return receipt, e
	}
	if e = privatefile.Write(filepath.Join(stage, auditRecoveryPending), append(encoded, '\n')); e != nil {
		return receipt, e
	}
	if e = s.DB.Close(); e != nil {
		return receipt, e
	}
	if e = os.Mkdir(filepath.Join(stage, "live"), 0700); e != nil {
		return receipt, e
	}
	if e = os.Rename(filepath.Join(stage, "tokens"), filepath.Join(stage, "live", "tokens")); e != nil {
		return receipt, e
	}
	if e = syncPlatformTree(stage); e != nil {
		return receipt, e
	}
	if e = activatePlatform(stage, options.Target); e != nil {
		return receipt, errors.New("exclusive recovery preparation failed; target must not exist")
	}
	published = true
	if e = syncDirectory(filepath.Dir(options.Target)); e != nil {
		return receipt, errors.New("pending recovered store published; directory sync failed, preserve target and resume")
	}
	receipt, e = resumeWitnessedPlatform(options.Target, options.CredentialOutput, options.WitnessConfig, options.ExpectedPartition, options.ExpectedPartitionUID)
	if e != nil {
		return receipt, fmt.Errorf("pending recovered store retained; resume explicitly before service startup: %w", e)
	}
	return receipt, nil
}
func validRecoveryOutput(target, output string) error {
	if !filepath.IsAbs(output) {
		return errors.New("absolute private credential output required")
	}
	relative, e := filepath.Rel(target, output)
	if e != nil || relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return errors.New("recovery credential must be outside recovered data")
	}
	return nil
}
func readRecoveryPlan(target string) (auditRecoveryPlan, error) {
	var plan auditRecoveryPlan
	file, e := regularFile(filepath.Join(target, auditRecoveryPending))
	if e != nil {
		return plan, errors.New("explicit pending recovery plan required")
	}
	defer file.Close()
	raw, e := io.ReadAll(io.LimitReader(file, platformManifestLimit+8193))
	if e != nil || len(raw) > int(platformManifestLimit+8192) {
		return plan, errors.New("invalid recovery plan size")
	}
	if uniqueJSON(raw) != nil || auditlog.Decode(bytes.NewReader(raw), &plan) != nil || plan.Version != 1 || !digestString(plan.ID) || !digestString(plan.ArchiveSHA256) || !identifier.MatchString(plan.Administrator) {
		return plan, errors.New("invalid pending recovery plan")
	}
	encoded, _ := json.Marshal(plan.Manifest)
	if _, e = decodePlatformManifest(encoded); e != nil {
		return plan, e
	}
	if plan.Manifest.Audit == nil {
		return plan, errors.New("witnessed recovery plan required")
	}
	return plan, nil
}
func validatePreparedEngineFiles(target string, manifest PlatformManifest) error {
	for _, entry := range manifest.Files {
		if entry.Path == "management.sqlite" {
			continue
		}
		path := filepath.Join(target, "live", filepath.FromSlash(entry.Path))
		file, e := regularFile(path)
		if e != nil {
			return e
		}
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(file, entry.Size+1))
		file.Close()
		if e != nil || n != entry.Size || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
			return errors.New("prepared engine object differs from authenticated snapshot")
		}
	}
	return nil
}
func savedRecoveryCredential(s *Store, name, output string) (CredentialMetadata, error) {
	var empty CredentialMetadata
	_, keyError := os.Lstat(output)
	_, ticketError := os.Lstat(output + ".pending.json")
	if os.IsNotExist(keyError) && os.IsNotExist(ticketError) {
		issue, e := s.IssueCredential(name, "", 24*60*60, "recover")
		if e != nil {
			return empty, e
		}
		secret := issue.Credential
		issue.Credential = ""
		raw, _ := json.Marshal(issue)
		if e = privatefile.Write(output+".pending.json", append(raw, '\n')); e != nil {
			return empty, e
		}
		if e = privatefile.Write(output, []byte(secret+"\n")); e != nil {
			return empty, e
		}
	}
	secret, e := privatefile.Read(output)
	if e != nil {
		return empty, errors.New("private recovery credential unavailable; preserve partial outputs and select a new output path if necessary")
	}
	ticket, e := privatefile.Read(output + ".pending.json")
	if e != nil {
		return empty, errors.New("recovery activation ticket unavailable; inspect before selecting new output")
	}
	var issue CredentialIssue
	if auditlog.Decode(bytes.NewReader(ticket), &issue) != nil || issue.Name != name || issue.Credential != "" {
		return empty, errors.New("saved activation ticket belongs to another recovery")
	}
	var storedName, storedHash string
	if e = s.DB.QueryRow("SELECT name,hash FROM credential_issues WHERE id=?", issue.ID).Scan(&storedName, &storedHash); e != nil || storedName != name || storedHash != Hash(strings.TrimSpace(string(secret))) {
		return empty, errors.New("saved credential does not belong to this staged store")
	}
	meta, e := s.ActivateCredential(issue.ID, strings.TrimSpace(string(secret)))
	if e != nil {
		return empty, e
	}
	if meta.Status != "active" {
		return empty, errors.New("saved recovery access is no longer active; select a new private output for trusted recovery")
	}
	return meta, nil
}

// ResumeWitnessedPlatform is the only activation path for a prepared witnessed target.
// It never overwrites a live store or discards a partially acknowledged journal.
func ResumeWitnessedPlatform(target, credentialOutput string, config *auditlog.Config) (PlatformReceipt, error) {
	return resumeWitnessedPlatform(target, credentialOutput, config, "", "")
}
func ResumeWitnessedPartition(target, credentialOutput string, config *auditlog.Config, partition, uid string) (PlatformReceipt, error) {
	return resumeWitnessedPlatform(target, credentialOutput, config, partition, uid)
}
func resumeWitnessedPlatform(target, credentialOutput string, config *auditlog.Config, partition, uid string) (receipt PlatformReceipt, err error) {
	if !filepath.IsAbs(target) || strings.ContainsAny(target, "?\r\n") || config == nil {
		return receipt, errors.New("absolute pending target and original witness configuration required")
	}
	plan, e := readRecoveryPlan(target)
	if e != nil {
		return receipt, e
	}
	if config.Stream != plan.Manifest.Audit.Stream || config.PublicKey != plan.Manifest.Audit.PublicKey {
		return receipt, errors.New("original witness identity required for recovery resumption")
	}
	if credentialOutput == "" {
		credentialOutput = plan.CredentialOutput
	}
	if e = validRecoveryOutput(target, credentialOutput); e != nil {
		return receipt, e
	}
	lock, e := LockData(target)
	if e != nil {
		return receipt, e
	}
	defer lock.Close()
	if e = verifyRestorePartition(plan.Manifest, partition, uid, true); e != nil {
		return receipt, e
	}
	schema, e := checkPlatformDB(filepath.Join(target, "management.sqlite"), plan.Manifest.Partition != "", false)
	if e != nil || schema != plan.Manifest.Schema {
		return receipt, errors.New("pending recovered database schema or integrity changed")
	}
	if e = validatePreparedEngineFiles(target, plan.Manifest); e != nil {
		return receipt, e
	}
	s, e := openStore(target, config, false)
	if e != nil {
		return receipt, e
	}
	defer s.DB.Close()
	if e = verifyPartitionBinding(s.DB, plan.Manifest); e != nil {
		return receipt, e
	}
	encodedPlan, _ := json.Marshal(plan)
	function := "platform:cold-restore:" + auditlog.Digest(encodedPlan)
	if e = verifyRecoveryPlanInStore(s, plan, function); e != nil {
		return receipt, e
	}
	var id int64
	var status, reason string
	e = s.DB.QueryRow("SELECT id,status,reason FROM audit WHERE function=? ORDER BY id DESC LIMIT 1", function).Scan(&id, &status, &reason)
	if e == sql.ErrNoRows {
		id, e = s.Intent("trusted-host-operator", function, "", 0)
	}
	if e != nil {
		return receipt, e
	}
	accessFunction := "platform:recovery-access:" + plan.ID + ":" + Hash(credentialOutput)
	var accessID int64
	var accessStatus string
	e = s.DB.QueryRow("SELECT id,status FROM audit WHERE function=? ORDER BY id DESC LIMIT 1", accessFunction).Scan(&accessID, &accessStatus)
	if e == sql.ErrNoRows {
		accessID, e = s.Intent("trusted-host-operator", accessFunction, "", 0)
	}
	if e != nil {
		return receipt, e
	}
	meta, e := savedRecoveryCredential(s, plan.Administrator, credentialOutput)
	if e != nil {
		return receipt, e
	}
	if accessStatus != "completed" {
		if e = s.Complete(accessID, "completed", 200, "selected recovery access saved and activated"); e != nil {
			return receipt, e
		}
	}
	message := "snapshot " + plan.Manifest.ID + " recovered with complete retained journal; archived access invalidated"
	if status != "completed" || reason != message {
		if e = s.Complete(id, "completed", 200, message); e != nil {
			return receipt, e
		}
	}
	if e = s.verifyAuditTrailLocked(); e != nil {
		return receipt, e
	}
	if e = s.flushAuditTrailLocked(); e != nil {
		return receipt, e
	}
	receipt = PlatformReceipt{StatefulProfile: plan.Manifest.StatefulProfile, ArchiveID: plan.Manifest.ID, ArchiveSHA256: plan.ArchiveSHA256, RecoveredAt: time.Now().UTC().Format(time.RFC3339Nano), Target: target, Administrator: meta, SnapshotAuditThrough: plan.Manifest.AuditThrough, CredentialsInvalidated: true, SessionsInvalidated: true, GrantsRevoked: true, AuditStream: config.Stream, AuditRestoredThrough: plan.JournalHead.Sequence, Partition: plan.Manifest.Partition, PartitionUID: plan.Manifest.PartitionUID, Applications: plan.Manifest.Applications, KeyPolicy: plan.Manifest.KeyPolicy}
	raw, e := json.MarshalIndent(receipt, "", "  ")
	if e != nil {
		return receipt, e
	}
	receiptPath := filepath.Join(target, "platform-recovery.json")
	if saved, err := privatefile.Read(receiptPath); err == nil {
		var prior PlatformReceipt
		if auditlog.Decode(bytes.NewReader(saved), &prior) != nil || prior.ArchiveID != receipt.ArchiveID || prior.ArchiveSHA256 != receipt.ArchiveSHA256 || prior.Target != target {
			return receipt, errors.New("existing recovery receipt differs from pending plan")
		}
		if prior.Administrator.Generation != receipt.Administrator.Generation {
			receiptPath = filepath.Join(target, fmt.Sprintf("platform-recovery-generation-%d.json", receipt.Administrator.Generation))
		}
	}
	if _, e = os.Lstat(receiptPath); os.IsNotExist(e) {
		if e = privatefile.Write(receiptPath, append(raw, '\n')); e != nil {
			return receipt, e
		}
	} else if e != nil {
		return receipt, e
	} else {
		saved, e := privatefile.Read(receiptPath)
		var prior PlatformReceipt
		if e != nil || auditlog.Decode(bytes.NewReader(saved), &prior) != nil || prior.ArchiveID != receipt.ArchiveID || prior.ArchiveSHA256 != receipt.ArchiveSHA256 || prior.Target != target || prior.Administrator.Generation != receipt.Administrator.Generation {
			return receipt, errors.New("existing recovery receipt differs from pending plan")
		}
	}
	if e = s.DB.Close(); e != nil {
		return receipt, e
	}
	if e = syncPlatformTree(target); e != nil {
		return receipt, e
	}
	if e = os.Remove(filepath.Join(target, auditRecoveryPending)); e != nil {
		return receipt, e
	}
	if e = syncDirectory(target); e != nil {
		return receipt, errors.New("recovery completed but final directory sync failed; inspect receipt")
	}
	return receipt, nil
}

func verifyRecoveryPlanInStore(s *Store, plan auditRecoveryPlan, function string) error {
	if e := s.auditClient.VerifyRetained(plan.JournalHead); e != nil {
		return e
	}
	if plan.JournalHead.Stream != plan.Manifest.Audit.Stream || plan.JournalHead.Sequence < plan.Manifest.Audit.Sequence {
		return errors.New("pending plan checkpoint is incompatible with snapshot")
	}
	var retained string
	if e := s.DB.QueryRow("SELECT hash FROM audit_trail WHERE sequence=?", plan.JournalHead.Sequence).Scan(&retained); e != nil {
		return e
	}
	if retained != plan.JournalHead.Head {
		return errors.New("pending plan checkpoint differs from retained journal")
	}
	publication, e := readAuditEvent(s.DB, plan.Manifest.BackupAuditID, false)
	if e != nil {
		return e
	}
	if publication.Function != "platform:backup" || publication.Status != "completed" || publication.RV != 200 || publication.Reason != "encrypted platform archive "+plan.Manifest.ID+" published sha256 "+plan.ArchiveSHA256 {
		return errors.New("pending plan differs from witnessed archive publication")
	}
	selected, e := s.CredentialMetadata(plan.Administrator)
	if e != nil || selected.Role != "administrator" || selected.Bootstrap {
		return errors.New("pending recovery requires its explicitly selected individual administrator")
	}
	rows, e := s.DB.Query("SELECT record FROM audit_trail WHERE sequence>? ORDER BY sequence", plan.JournalHead.Sequence)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var record auditlog.Record
		if e = rows.Scan(&raw); e != nil {
			return e
		}
		if json.Unmarshal([]byte(raw), &record) != nil {
			return errors.New("invalid recovery journal metadata")
		}
		if strings.HasPrefix(record.Event.Function, "platform:cold-restore:") && record.Event.Function != function {
			return errors.New("pending recovery plan changed after its witnessed authorization")
		}
	}
	return rows.Err()
}
