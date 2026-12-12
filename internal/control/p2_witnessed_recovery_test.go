package control

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

// Metadata/engine-file fixture. The Kubernetes profile exercises real token
// objects and native RSA/ML-DSA operations through the gateway.
func p2WitnessedRecoveryFixture(t *testing.T) (*witnessFixture, *Store, PlatformRestoreOptions, PlatformManifest, LogicalKey, string) {
	t.Helper()
	s, _, _, options := platformFixture(t)
	p, e := NewPartitionRuntime(s, "alpha", "/run/p2-test", "/module", []string{"signer"})
	if e != nil {
		t.Fatal(e)
	}
	testAssignment(t, s, p, "signer")
	if e = s.EnableKeyPolicy(t.TempDir()); e != nil {
		t.Fatal(e)
	}
	admin := Principal{Name: "recover-admin", Role: "administrator"}
	key, _, e := s.beginLogicalKey(admin, "proof-token", "test-owner", "RSA", "recovery-key")
	if e != nil {
		t.Fatal(e)
	}
	data, _ := json.Marshal(map[string]string{"id": strings.Repeat("a", 32), "public_ref": "7265662d707562", "private_ref": "7265662d70726976", "fingerprint": strings.Repeat("b", 64)})
	key, e = s.activateLogicalKey(key.ID, data)
	if e != nil {
		t.Fatal(e)
	}
	owner := Principal{Name: "test-owner", Role: "operator"}
	if _, e = s.grantKey(owner, key.ID, "signer", 3600); e != nil {
		t.Fatal(e)
	}
	s.DB.Close()
	w := newWitnessFixture(t)
	plan, e := InspectAuditEnrollment(s.Dir, &w.config)
	if e != nil || plan.Version != 3 || plan.KeyPolicy != keyPolicyMode || plan.PartitionUID != p.UID {
		t.Fatal("P2 enrollment scope missing", plan, e)
	}
	if _, e = EnrollAudit(s.Dir, &w.config, plan); e != nil {
		t.Fatal(e)
	}
	bound, e := OpenWithAudit(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { bound.DB.Close() })
	if _, e = NewPartitionRuntime(bound, "alpha", "/run/p2-witnessed", "/module", []string{"signer"}); e != nil {
		t.Fatal(e)
	}
	if e = bound.EnableKeyPolicy(filepath.Join(s.Dir, "live", "tokens")); e != nil {
		t.Fatal(e)
	}
	raw, e := privatefile.Read(options.IdentityFile)
	if e != nil {
		t.Fatal(e)
	}
	identity, e := age.ParseX25519Identity(strings.TrimSpace(string(raw)))
	if e != nil {
		t.Fatal(e)
	}
	manifest, e := backupPlatformWithAudit(s.Dir, identity.Recipient().String(), options.Archive, fixtureInventory, &w.config)
	if e != nil || manifest.KeyPolicy != keyPolicyMode || manifest.Format != 2 {
		t.Fatal("P2 witnessed snapshot missing", manifest, e)
	}
	options.WitnessConfig = &w.config
	options.ExpectedPartition = "alpha"
	options.ExpectedPartitionUID = p.UID
	options.AuditJournal = filepath.Join(filepath.Dir(options.Archive), "current.jsonl")
	return w, bound, options, manifest, key, key.privateRef
}

func appendP2SigningEvidence(t *testing.T, s *Store, key LogicalKey) {
	t.Helper()
	id, e := s.Intent("application:signer", "C_Sign", key.Token, 0x40)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.keyAudit(id, Call{ProvisionID: key.ID, KeyEpoch: Hash("synthetic-grant-epoch")}); e != nil {
		t.Fatal(e)
	}
	if e = s.Complete(id, "completed", 0, ""); e != nil {
		t.Fatal(e)
	}
}

func TestP2WitnessedRecoveryPreservesKeysAndRequiresFreshGrant(t *testing.T) {
	w, source, options, manifest, key, ref := p2WitnessedRecoveryFixture(t)
	appendP2SigningEvidence(t, source, key)
	if e := ExportOfflineAudit(source.Dir, options.AuditJournal, &w.config); e != nil {
		t.Fatal(e)
	}
	older, e := OpenWithAudit(source.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer older.DB.Close()
	receipt, e := restoreWitnessedPlatform(options, fixtureInventory)
	if e != nil || receipt.KeyPolicy != keyPolicyMode || receipt.PartitionUID != manifest.PartitionUID || !receipt.GrantsRevoked {
		t.Fatal("P2 witnessed restore failed", receipt, e)
	}
	if _, e = older.Intent("stale-writer", "C_Sign", key.Token, 0x40); e == nil {
		t.Fatal("older P2 writer was not fenced")
	}
	recovered, e := OpenWithAudit(options.Target, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer recovered.DB.Close()
	p, e := NewPartitionRuntime(recovered, "alpha", "/run/p2-recovered", "/module", []string{"signer"})
	if e != nil {
		t.Fatal(e)
	}
	if e = recovered.EnableKeyPolicy(filepath.Join(options.Target, "live", "tokens")); e != nil {
		t.Fatal(e)
	}
	copy, e := recovered.logicalKey("id=?", key.ID)
	if e != nil || copy.Fingerprint != key.Fingerprint || copy.privateRef != ref || copy.State != "active" {
		t.Fatal("trusted logical key binding changed", copy, e)
	}
	var revoked int
	if e = recovered.DB.QueryRow("SELECT COUNT(*) FROM key_sign_grants WHERE key_id=? AND revoked_at IS NOT NULL", key.ID).Scan(&revoked); e != nil || revoked != 1 {
		t.Fatal("archived key grant retained authority", e)
	}
	var attributed int
	if e = recovered.DB.QueryRow("SELECT COUNT(*) FROM key_operation_audit WHERE key_id=?", key.ID).Scan(&attributed); e != nil || attributed == 0 {
		t.Fatal("signed post-snapshot key attribution lost", e)
	}
	var epoch string
	if e = recovered.DB.QueryRow("SELECT epoch FROM key_operation_audit WHERE key_id=? ORDER BY audit_id DESC LIMIT 1", key.ID).Scan(&epoch); e != nil || epoch != Hash("synthetic-grant-epoch") {
		t.Fatal("signed per-key grant epoch lost", e)
	}
	call := Call{Caller: "application", Application: "signer", Token: key.Token, KeyPolicy: keyPolicyMode, ObjectRef: ref, Mechanism: 0x40, HasMechanism: true, Function: "C_SignInit"}
	if rv, _, _ := recovered.keyDecision(call); rv == 0 {
		t.Fatal("archived sign grant revived")
	}
	issue, e := recovered.IssueCredential("test-owner", "", 3600, "recover")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = recovered.ActivateCredential(issue.ID, issue.Credential); e != nil {
		t.Fatal(e)
	}
	if _, e = p.SetMember("test-owner", 3600); e != nil {
		t.Fatal(e)
	}
	if _, e = p.Assign("signer", "test-owner", 3600); e != nil {
		t.Fatal(e)
	}
	if _, e = recovered.grantKey(Principal{Name: "test-owner", Role: "operator"}, key.ID, "signer", 3600); e != nil {
		t.Fatal(e)
	}
	if rv, _, _ := recovered.keyDecision(call); rv != 0 {
		t.Fatal("fresh explicit grant could not sign", rv)
	}
	verifyWitnessedExport(t, recovered, w)
}

func TestP2WitnessedRecoveryRejectsPostSnapshotKeyLifecycle(t *testing.T) {
	for _, function := range []string{"management:POST /api/v1/key-policy/keys", "management:DELETE /api/v1/key-policy/keys/{id}"} {
		t.Run(function, func(t *testing.T) {
			w, source, options, _, key, _ := p2WitnessedRecoveryFixture(t)
			id, e := source.Intent("administrator", function, key.Token, 0)
			if e != nil {
				t.Fatal(e)
			}
			if e = source.Complete(id, "completed", 200, ""); e != nil {
				t.Fatal(e)
			}
			if e = ExportOfflineAudit(source.Dir, options.AuditJournal, &w.config); e != nil {
				t.Fatal(e)
			}
			if _, e = restoreWitnessedPlatform(options, fixtureInventory); e == nil {
				t.Fatal("post-snapshot key lifecycle admitted without a matching archive")
			}
			if _, e = os.Stat(options.Target); !os.IsNotExist(e) {
				t.Fatal("rejected P2 restore published a target")
			}
		})
	}
}

func TestP2WitnessedRequiresReviewedEnrollmentBeforeStartup(t *testing.T) {
	s, _, _, _ := p2Fixture(t)
	dir := s.Dir
	s.DB.Close()
	w := newWitnessFixture(t)
	if _, e := OpenWithAudit(dir, &w.config); e == nil {
		t.Fatal("unreviewed P2 mode bound itself to a witness")
	}
	db, e := sqliteRead(filepath.Join(dir, "management.sqlite"), false)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	var bound int
	if e = db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='audit_trail_identity'").Scan(&bound); e != nil || bound != 0 {
		t.Fatal("failed startup changed P2 witness binding", e)
	}
}

func TestP2WitnessedRecoveryRejectsWrongOrStaleEvidence(t *testing.T) {
	for _, which := range []string{"wrong-witness", "stale-journal", "unknown-key"} {
		t.Run(which, func(t *testing.T) {
			w, source, options, _, key, _ := p2WitnessedRecoveryFixture(t)
			switch which {
			case "wrong-witness":
				options.WitnessConfig = &newWitnessFixture(t).config
			case "stale-journal":
				appendP2SigningEvidence(t, source, key)
			case "unknown-key":
				id, e := source.Intent("application:signer", "C_Sign", key.Token, 0x40)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = source.DB.Exec("INSERT INTO key_operation_audit VALUES(?,?,?)", id, Hash("absent-key"), ""); e != nil {
					t.Fatal(e)
				}
				if e = source.Complete(id, "completed", 0, ""); e != nil {
					t.Fatal(e)
				}
			}
			if e := ExportOfflineAudit(source.Dir, options.AuditJournal, &w.config); e != nil {
				t.Fatal(e)
			}
			if which == "stale-journal" {
				// The new signed operation happened after the old archive, but the
				// chosen journal lacks that current witness head.
				raw, e := os.ReadFile(options.AuditJournal)
				if e != nil {
					t.Fatal(e)
				}
				lines := strings.SplitAfter(string(raw), "\n")
				if len(lines) < 3 {
					t.Fatal("fixture journal too short")
				}
				if e = os.WriteFile(options.AuditJournal, []byte(strings.Join(lines[:len(lines)-2], "")), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := restoreWitnessedPlatform(options, fixtureInventory); e == nil {
				t.Fatal("invalid P2 recovery evidence admitted")
			}
			if _, e := os.Stat(options.Target); !os.IsNotExist(e) {
				t.Fatal("rejected P2 recovery published target")
			}
		})
	}
}
