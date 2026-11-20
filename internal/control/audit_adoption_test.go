package control

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

func enrollmentFixture(t *testing.T) (*witnessFixture, *Store, AuditEnrollmentPlan) {
	t.Helper()
	w := newWitnessFixture(t)
	s := testStore(t)
	id, e := s.Intent("legacy-user", "C_Sign", "proof-token", 0x40)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Complete(id, "completed", 0, ""); e != nil {
		t.Fatal(e)
	}
	s.DB.Close()
	plan, e := InspectAuditEnrollment(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	return w, s, plan
}
func TestEnrollmentPreservesLegacyHistoryAndLabelsBaseline(t *testing.T) {
	w, s, plan := enrollmentFixture(t)
	if plan.AuditCount != 1 {
		t.Fatal(plan)
	}
	receipt, e := EnrollAudit(s.Dir, &w.config, plan)
	if e != nil {
		t.Fatal(e)
	}
	if receipt.Integrity != "verified" {
		t.Fatal(receipt)
	}
	enrolled, e := OpenWithAudit(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer enrolled.DB.Close()
	event, e := readAuditEvent(enrolled.DB, 1, false)
	if e != nil || event.Actor != "legacy-user" || event.Status != "completed" {
		t.Fatal("legacy evidence changed")
	}
	var raw string
	if e = enrolled.DB.QueryRow("SELECT record FROM audit_trail WHERE sequence=1").Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var record auditlog.Record
	json.Unmarshal([]byte(raw), &record)
	if record.Kind != "baseline" {
		t.Fatal("legacy event presented as witnessed execution")
	}
	verifyWitnessedExport(t, enrolled, w)
	enrolled.DB.Close()
	if _, e = EnrollAudit(s.Dir, &w.config, plan); e != nil {
		t.Fatal("idempotent enrollment failed", e)
	}
	if _, e = Open(s.Dir); e == nil {
		t.Fatal("enrollment binding downgraded")
	}
}
func TestEnrollmentStaleReviewAndInterruptedAcknowledgement(t *testing.T) {
	w, s, plan := enrollmentFixture(t)
	local, e := Open(s.Dir)
	if e != nil {
		t.Fatal(e)
	}
	id, e := local.Intent("new", "C_Sign", "proof", 0x40)
	if e != nil {
		t.Fatal(e)
	}
	local.Complete(id, "completed", 0, "")
	local.DB.Close()
	if _, e = EnrollAudit(s.Dir, &w.config, plan); e == nil {
		t.Fatal("stale enrollment review accepted")
	}
	plan, e = InspectAuditEnrollment(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	w.lostAck.Store(true)
	if _, e = EnrollAudit(s.Dir, &w.config, plan); e == nil {
		t.Fatal("lost acknowledgement falsely succeeded")
	}
	if _, e = Open(s.Dir); e == nil {
		t.Fatal("partial enrollment selected local fallback")
	}
	if _, e = EnrollAudit(s.Dir, &w.config, plan); e != nil {
		t.Fatal("enrollment did not resume", e)
	}
}
func witnessedPlatformFixture(t *testing.T) (*witnessFixture, *Store, PlatformRestoreOptions, PlatformManifest, string, string) {
	t.Helper()
	s, admin, cookie, options := platformFixture(t)
	id, e := s.Intent("legacy-user", "C_Sign", "proof-token", 0x40)
	if e != nil {
		t.Fatal(e)
	}
	s.Complete(id, "completed", 0, "")
	s.DB.Close()
	w := newWitnessFixture(t)
	plan, e := InspectAuditEnrollment(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = EnrollAudit(s.Dir, &w.config, plan); e != nil {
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
	if e != nil {
		t.Fatal(e)
	}
	options.WitnessConfig = &w.config
	options.AuditJournal = filepath.Join(filepath.Dir(options.Archive), "audit.jsonl")
	if e = ExportOfflineAudit(s.Dir, options.AuditJournal, &w.config); e != nil {
		t.Fatal(e)
	}
	return w, s, options, manifest, admin, cookie
}
func TestWitnessedPlatformRecoveryRetainsHistoryAndFencesOlderStore(t *testing.T) {
	w, s, options, manifest, admin, cookie := witnessedPlatformFixture(t)
	if manifest.Format != 2 || manifest.Audit == nil {
		t.Fatal("witness checkpoint missing")
	}
	old, e := OpenWithAudit(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer old.DB.Close()
	receipt, e := restoreWitnessedPlatform(options, fixtureInventory)
	if e != nil {
		t.Fatal(e)
	}
	if receipt.AuditStream != w.config.Stream || !receipt.CredentialsInvalidated {
		t.Fatal(receipt)
	}
	if _, e = old.Intent("old-instance", "C_Sign", "proof-token", 0x40); e == nil {
		t.Fatal("older store was not fenced")
	}
	restored, e := OpenWithAudit(options.Target, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.DB.Close()
	if _, e = restored.Authenticate(admin); e == nil {
		t.Fatal("archived credential revived")
	}
	if _, e = restored.Cookie(cookie); e == nil {
		t.Fatal("archived session revived")
	}
	key, e := privatefile.Read(options.CredentialOutput)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = restored.Authenticate(strings.TrimSpace(string(key))); e != nil {
		t.Fatal(e)
	}
	original, e := os.ReadFile(filepath.Join(options.Target, "live", "tokens", "fixture-token", "proof.object"))
	if e != nil || string(original) != "engine-object-fixture" {
		t.Fatal("engine object changed")
	}
	var failures int
	if e = restored.DB.QueryRow("SELECT failures FROM lockouts WHERE token='proof-token'").Scan(&failures); e != nil || failures != 2 {
		t.Fatal("snapshot lockout lost")
	}
	verifyWitnessedExport(t, restored, w)
}
func TestWitnessedPlatformRecoveryRejectsStaleOrModifiedJournal(t *testing.T) {
	for _, kind := range []string{"stale", "modified", "missing"} {
		t.Run(kind, func(t *testing.T) {
			w, s, options, _, _, _ := witnessedPlatformFixture(t)
			if kind == "stale" {
				live, e := OpenWithAudit(s.Dir, &w.config)
				if e != nil {
					t.Fatal(e)
				}
				auditedOperation(t, live)
				live.DB.Close()
			} else if kind == "modified" {
				raw, _ := os.ReadFile(options.AuditJournal)
				os.WriteFile(options.AuditJournal, bytes.Replace(raw, []byte("legacy-user"), []byte("changed-user"), 1), 0600)
			} else {
				os.Remove(options.AuditJournal)
			}
			if _, e := restoreWitnessedPlatform(options, fixtureInventory); e == nil {
				t.Fatal("invalid journal accepted")
			}
			if _, e := os.Stat(options.Target); !os.IsNotExist(e) {
				t.Fatal("invalid evidence published a target")
			}
			if _, e := os.Stat(options.CredentialOutput); !os.IsNotExist(e) {
				t.Fatal("invalid evidence created credentials")
			}
		})
	}
}
func TestWitnessedPlatformRecoveryResumesAfterLostAcknowledgement(t *testing.T) {
	w, _, options, _, _, _ := witnessedPlatformFixture(t)
	w.lostAck.Store(true)
	if _, e := restoreWitnessedPlatform(options, fixtureInventory); e == nil {
		t.Fatal("lost recovery acknowledgement falsely succeeded")
	}
	if _, e := os.Stat(filepath.Join(options.Target, auditRecoveryPending)); e != nil {
		t.Fatal("pending recovery target discarded", e)
	}
	if _, e := OpenWithAudit(options.Target, &w.config); e == nil {
		t.Fatal("pending recovery store started")
	}
	receipt, e := ResumeWitnessedPlatform(options.Target, options.CredentialOutput, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	if receipt.AuditStream != w.config.Stream {
		t.Fatal(receipt)
	}
	restored, e := OpenWithAudit(options.Target, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.DB.Close()
	verifyWitnessedExport(t, restored, w)
}

func TestWitnessedRecoveryRejectsReencryptedLookalike(t *testing.T) {
	_, _, options, _, _, _ := witnessedPlatformFixture(t)
	raw, e := privatefile.Read(options.IdentityFile)
	if e != nil {
		t.Fatal(e)
	}
	key, e := age.ParseX25519Identity(strings.TrimSpace(string(raw)))
	if e != nil {
		t.Fatal(e)
	}
	input, e := os.Open(options.Archive)
	if e != nil {
		t.Fatal(e)
	}
	plain, e := age.Decrypt(input, key)
	if e != nil {
		t.Fatal(e)
	}
	payload, e := io.ReadAll(plain)
	input.Close()
	if e != nil {
		t.Fatal(e)
	}
	forged := options.Archive + ".reencrypted"
	output, e := os.OpenFile(forged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	writer, e := age.Encrypt(output, key.Recipient())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = writer.Write(payload); e != nil {
		t.Fatal(e)
	}
	writer.Close()
	output.Close()
	options.Archive = forged
	if _, e = restoreWitnessedPlatform(options, fixtureInventory); e == nil {
		t.Fatal("encryption incorrectly established producer identity")
	}
	if _, e = os.Stat(options.Target); !os.IsNotExist(e) {
		t.Fatal("lookalike archive published a target")
	}
}
func TestPendingRecoveryPlanCannotChangeAfterWitnessedIntent(t *testing.T) {
	w, _, options, _, _, _ := witnessedPlatformFixture(t)
	w.lostAck.Store(true)
	if _, e := restoreWitnessedPlatform(options, fixtureInventory); e == nil {
		t.Fatal("lost acknowledgement unexpectedly succeeded")
	}
	filename := filepath.Join(options.Target, auditRecoveryPending)
	raw, e := os.ReadFile(filename)
	if e != nil {
		t.Fatal(e)
	}
	var plan auditRecoveryPlan
	json.Unmarshal(raw, &plan)
	plan.ID = Hash("changed recovery authorization")
	changed, _ := json.Marshal(plan)
	os.WriteFile(filename, changed, 0600)
	if _, e = ResumeWitnessedPlatform(options.Target, options.CredentialOutput, &w.config); e == nil {
		t.Fatal("changed recovery authorization accepted")
	}
	if _, e = os.Stat(options.CredentialOutput); !os.IsNotExist(e) {
		t.Fatal("changed plan issued access")
	}
	os.WriteFile(filename, raw, 0600)
	if _, e = ResumeWitnessedPlatform(options.Target, options.CredentialOutput, &w.config); e != nil {
		t.Fatal("original plan did not resume", e)
	}
}

func TestEnrollmentLeavesAuthorityPolicyLockoutsAndRemindersIntact(t *testing.T) {
	source, _, _, _ := platformFixture(t)
	tables := []string{"identities", "identity_lifecycle", "cookies", "cookie_generations", "credential_issues", "lockouts", "settings", "reminder_preferences", "pin_reminders", "pin_changes", "progress"}
	snapshot := func(db *sql.DB) map[string]string {
		result := map[string]string{}
		for _, table := range tables {
			rows, e := db.Query("SELECT * FROM " + table + " ORDER BY 1")
			if e != nil {
				t.Fatal(e)
			}
			columns, _ := rows.Columns()
			var all [][]any
			for rows.Next() {
				values := make([]any, len(columns))
				pointers := make([]any, len(columns))
				for i := range values {
					pointers[i] = &values[i]
				}
				if e = rows.Scan(pointers...); e != nil {
					t.Fatal(e)
				}
				all = append(all, values)
			}
			if e = rows.Err(); e != nil {
				t.Fatal(e)
			}
			rows.Close()
			raw, _ := json.Marshal(all)
			result[table] = auditlog.Digest(raw)
		}
		return result
	}
	before := snapshot(source.DB)
	source.DB.Close()
	witness := newWitnessFixture(t)
	plan, e := InspectAuditEnrollment(source.Dir, &witness.config)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = EnrollAudit(source.Dir, &witness.config, plan); e != nil {
		t.Fatal(e)
	}
	enrolled, e := OpenWithAudit(source.Dir, &witness.config)
	if e != nil {
		t.Fatal(e)
	}
	defer enrolled.DB.Close()
	after := snapshot(enrolled.DB)
	for _, table := range tables {
		if before[table] != after[table] {
			t.Fatal("enrollment changed preserved table", table)
		}
	}
	var exported bytes.Buffer
	if e = enrolled.ExportAuditTrail(&exported); e != nil {
		t.Fatal(e)
	}
	observer, e := auditlog.NewClient(witness.observer)
	if e != nil {
		t.Fatal(e)
	}
	head, e := observer.Head()
	if e != nil {
		t.Fatal(e)
	}
	_, baseline, e := auditlog.VerifyExportDetailed(&exported, head, nil)
	if e != nil || baseline != plan.AuditCount {
		t.Fatal("baseline count did not match reviewed plan", e)
	}
}
