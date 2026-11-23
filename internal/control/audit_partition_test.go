package control

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

func p1WitnessedFixture(t *testing.T) (*witnessFixture, *Store, PlatformRestoreOptions, PlatformManifest, string, string) {
	t.Helper()
	s, admin, cookie, o := platformFixture(t)
	p, e := NewPartitionRuntime(s, "alpha", "/run/p1-test", "/module", []string{"signer"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.SetMember("recover-admin", 86400); e != nil {
		t.Fatal(e)
	}
	if _, e = p.Assign("signer", "recover-admin", 86400); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec("INSERT INTO application_grants VALUES('signer','archived-generation',9999999999,'active')"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec("INSERT INTO application_lease_bindings VALUES('signer','recover-admin',1,1,1)"); e != nil {
		t.Fatal(e)
	}
	s.DB.Close()
	w := newWitnessFixture(t)
	plan, e := InspectAuditEnrollment(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	if plan.Version != 2 || plan.Partition != "alpha" || plan.PartitionUID != p.UID || len(plan.Applications) != 1 {
		t.Fatal("partition scope absent from review")
	}
	if _, e = EnrollAudit(s.Dir, &w.config, plan); e != nil {
		t.Fatal(e)
	}
	keyRaw, _ := privatefile.Read(o.IdentityFile)
	key, e := age.ParseX25519Identity(strings.TrimSpace(string(keyRaw)))
	if e != nil {
		t.Fatal(e)
	}
	m, e := backupPlatformWithAudit(s.Dir, key.Recipient().String(), o.Archive, fixtureInventory, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	if m.PartitionUID != p.UID || m.Format != 2 {
		t.Fatal("partition manifest not retained")
	}
	o.WitnessConfig = &w.config
	o.AuditJournal = filepath.Join(filepath.Dir(o.Archive), "journal.jsonl")
	o.ExpectedPartition = m.Partition
	o.ExpectedPartitionUID = m.PartitionUID
	if e = ExportOfflineAudit(s.Dir, o.AuditJournal, &w.config); e != nil {
		t.Fatal(e)
	}
	return w, s, o, m, admin, cookie
}
func TestP1WitnessedRecoveryPreservesRealmAndRequiresFreshAdmission(t *testing.T) {
	w, source, o, m, old, cookie := p1WitnessedFixture(t)
	older, e := OpenWithAudit(source.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer older.DB.Close()
	receipt, e := restoreWitnessedPlatform(o, fixtureInventory)
	if e != nil {
		t.Fatal(e)
	}
	if receipt.Partition != m.Partition || receipt.PartitionUID != m.PartitionUID || !sameApplications(receipt.Applications, m.Applications) || !receipt.GrantsRevoked {
		t.Fatal("lost recovered realm")
	}
	recovered, e := OpenWithAudit(o.Target, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer recovered.DB.Close()
	if _, e = recovered.Authenticate(old); e == nil {
		t.Fatal("archived management credential revived")
	}
	if _, e = recovered.Cookie(cookie); e == nil {
		t.Fatal("archived cookie revived")
	}
	for _, table := range []string{"partition_memberships", "application_assignments"} {
		var active int
		if e = recovered.DB.QueryRow("SELECT count(*) FROM " + table + " WHERE revoked_at IS NULL").Scan(&active); e != nil || active != 0 {
			t.Fatal("archived authority revived", table)
		}
	}
	var bindings, active int
	recovered.DB.QueryRow("SELECT count(*) FROM application_lease_bindings").Scan(&bindings)
	recovered.DB.QueryRow("SELECT count(*) FROM application_grants WHERE state='active'").Scan(&active)
	if bindings != 0 || active != 0 {
		t.Fatal("archived native admission revived")
	}
	p, e := NewPartitionRuntime(recovered, "alpha", "/run/p1-test", "/module", m.Applications)
	if e != nil {
		t.Fatal(e)
	}
	if p.UID != m.PartitionUID {
		t.Fatal("partition UID changed")
	}
	secret, _ := privatefile.Read(o.CredentialOutput)
	principal, e := recovered.Authenticate(strings.TrimSpace(string(secret)))
	if e != nil {
		t.Fatal(e)
	}
	if p.Access(principal) {
		t.Fatal("recovery admin silently became a partition member")
	}
	if _, e = p.SetMember(principal.Name, 3600); e != nil {
		t.Fatal(e)
	}
	if !p.Access(principal) {
		t.Fatal("explicit fresh membership unavailable")
	}
	if _, e = older.Intent("stale-source", "C_Sign", "proof-token", 0x40); e == nil {
		t.Fatal("older partition writer was not fenced")
	}
	verifyWitnessedExport(t, recovered, w)
}
func TestP1WitnessedRestoreRejectsWrongOrMissingRealmAndWitness(t *testing.T) {
	for _, kind := range []string{"missing-confirmation", "wrong-name", "wrong-uid", "wrong-witness", "missing-journal", "stale-journal", "witness-outage"} {
		t.Run(kind, func(t *testing.T) {
			w, source, o, _, _, _ := p1WitnessedFixture(t)
			switch kind {
			case "missing-confirmation":
				o.ExpectedPartition = ""
				o.ExpectedPartitionUID = ""
			case "wrong-name":
				o.ExpectedPartition = "beta"
			case "wrong-uid":
				o.ExpectedPartitionUID = Hash("different realm")
			case "wrong-witness":
				other := newWitnessFixture(t)
				o.WitnessConfig = &other.config
			case "missing-journal":
				os.Remove(o.AuditJournal)
			case "stale-journal":
				live, e := OpenWithAudit(source.Dir, &w.config)
				if e != nil {
					t.Fatal(e)
				}
				id, _ := live.Intent("fixture", "later", "", 0)
				live.Complete(id, "completed", 0, "")
				live.DB.Close()
			case "witness-outage":
				w.unavailable.Store(true)
			}
			if _, e := restoreWitnessedPlatform(o, fixtureInventory); e == nil {
				t.Fatal("unqualified P1 recovery accepted")
			}
			if _, e := os.Lstat(o.Target); !os.IsNotExist(e) {
				t.Fatal("invalid recovery published target")
			}
			if _, e := os.Lstat(o.CredentialOutput); !os.IsNotExist(e) {
				t.Fatal("invalid recovery issued access")
			}
		})
	}
}
func TestP1PendingRecoveryKeepsRealmAndRejectsChangedIdentity(t *testing.T) {
	w, _, o, m, _, _ := p1WitnessedFixture(t)
	w.lostAck.Store(true)
	if _, e := restoreWitnessedPlatform(o, fixtureInventory); e == nil {
		t.Fatal("lost acknowledgement reported success")
	}
	if _, e := ResumeWitnessedPlatform(o.Target, o.CredentialOutput, &w.config); e == nil {
		t.Fatal("P1 recovery resumed without realm confirmation")
	}
	if _, e := ResumeWitnessedPartition(o.Target, o.CredentialOutput, &w.config, "beta", m.PartitionUID); e == nil {
		t.Fatal("wrong realm resumed")
	}
	if _, e := OpenWithAudit(o.Target, &w.config); e == nil {
		t.Fatal("pending target admitted")
	}
	if _, e := ResumeWitnessedPartition(o.Target, o.CredentialOutput, &w.config, m.Partition, m.PartitionUID); e != nil {
		t.Fatal(e)
	}
}
func TestP1EnrollmentPlanBindsUIDAndApplicationSet(t *testing.T) {
	for _, which := range []string{"uid", "applications", "p2-schema"} {
		t.Run(which, func(t *testing.T) {
			s := testStore(t)
			p, e := NewPartitionRuntime(s, "alpha", "/run/p1-test", "/module", []string{"signer"})
			if e != nil {
				t.Fatal(e)
			}
			_ = p
			s.DB.Close()
			w := newWitnessFixture(t)
			plan, e := InspectAuditEnrollment(s.Dir, &w.config)
			if e != nil {
				t.Fatal(e)
			}
			local, e := Open(s.Dir)
			if e != nil {
				t.Fatal(e)
			}
			switch which {
			case "uid":
				local.DB.Exec("UPDATE settings SET value=? WHERE name='partition_uid'", Hash("foreign UID"))
			case "applications":
				local.SaveSetting("partition_applications", []string{"other"})
			case "p2-schema":
				local.DB.Exec(keyPolicySchema)
			}
			local.DB.Close()
			if _, e = EnrollAudit(s.Dir, &w.config, plan); e == nil {
				t.Fatal("changed reviewed scope accepted")
			}
		})
	}
}
func TestP2StillRefusedByEnrollmentAndWitnessedBackup(t *testing.T) {
	s := testStore(t)
	_, e := NewPartitionRuntime(s, "alpha", "/run/p1-test", "/module", []string{"signer"})
	if e != nil {
		t.Fatal(e)
	}
	s.DB.Exec(keyPolicySchema)
	s.DB.Close()
	w := newWitnessFixture(t)
	if _, e = InspectAuditEnrollment(s.Dir, &w.config); e == nil {
		t.Fatal("empty P2 schema admitted")
	}
}
func TestP1WitnessedRuntimeCannotChangeOriginalApplications(t *testing.T) {
	w, source, _, _, _, _ := p1WitnessedFixture(t)
	s, e := OpenWithAudit(source.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	if _, e = NewPartitionRuntime(s, "alpha", "/run/p1-test", "/module", []string{"other"}); e == nil {
		t.Fatal("changed witnessed application scope accepted")
	}
	var raw string
	s.DB.QueryRow("SELECT value FROM settings WHERE name='partition_applications'").Scan(&raw)
	var apps []string
	json.Unmarshal([]byte(raw), &apps)
	if !sameApplications(apps, []string{"signer"}) {
		t.Fatal("failed startup changed scope")
	}
}
func TestP1ScopeRejectsBrokenOrUnboundMetadata(t *testing.T) {
	s := testStore(t)
	defer s.DB.Close()
	s.DB.Exec(applicationGrantsSchema + ";" + membershipSchema)
	if _, _, _, e := witnessedPartitionScope(s.DB); e == nil {
		t.Fatal("unbound partition schema admitted")
	}
}

func TestP1LegacyBaselineCannotSubstituteWitnessedRealmBinding(t *testing.T) {
	s := testStore(t)
	p, e := NewPartitionRuntime(s, "alpha", "/run/p1-test", "/module", []string{"signer"})
	if e != nil {
		t.Fatal(e)
	}
	function := "platform:partition-bind:" + p.UID
	id, e := s.Intent("legacy", function, "", 0)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Complete(id, "completed", 200, partitionBindingMessage("alpha", p.UID, []string{"signer"})); e != nil {
		t.Fatal(e)
	}
	s.DB.Close()
	w := newWitnessFixture(t)
	plan, e := InspectAuditEnrollment(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = EnrollAudit(s.Dir, &w.config, plan); e != nil {
		t.Fatal(e)
	}
	bound, e := OpenWithAudit(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer bound.DB.Close()
	var latest int64
	if e = bound.DB.QueryRow("SELECT id FROM audit WHERE function=? ORDER BY id DESC LIMIT 1", function).Scan(&latest); e != nil || latest == id || !partitionBindingWasWitnessed(bound.DB, latest) || partitionBindingWasWitnessed(bound.DB, id) {
		t.Fatal("historical baseline used as realm authorization")
	}
}
func TestP1PendingMetadataTamperCannotIssueRecoveryAccess(t *testing.T) {
	w, _, o, m, _, _ := p1WitnessedFixture(t)
	w.lostAck.Store(true)
	if _, e := restoreWitnessedPlatform(o, fixtureInventory); e == nil {
		t.Fatal("missing ack succeeded")
	}
	db, e := sqliteRead(filepath.Join(o.Target, "management.sqlite"), false)
	if e != nil {
		t.Fatal(e)
	}
	db.Close()
	// Use the trusted database-owner test actor to alter only this prepared copy.
	writable, e := sql.Open("sqlite3", filepath.Join(o.Target, "management.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = writable.Exec("UPDATE settings SET value=? WHERE name='partition_uid'", Hash("foreign")); e != nil {
		t.Fatal(e)
	}
	writable.Close()
	if _, e = ResumeWitnessedPartition(o.Target, o.CredentialOutput, &w.config, m.Partition, m.PartitionUID); e == nil {
		t.Fatal("tampered pending realm admitted")
	}
	if _, e = os.Stat(o.CredentialOutput); !os.IsNotExist(e) {
		t.Fatal("tampered realm received access")
	}
}

func TestP1EnrollmentRejectsIncompleteSchemaBeforeBinding(t *testing.T) {
	s := testStore(t)
	_, e := NewPartitionRuntime(s, "alpha", "/run/p1-test", "/module", []string{"signer"})
	if e != nil {
		t.Fatal(e)
	}
	s.DB.Close()
	w := newWitnessFixture(t)
	plan, e := InspectAuditEnrollment(s.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite3", filepath.Join(s.Dir, "management.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("DROP TABLE partition_memberships"); e != nil {
		t.Fatal(e)
	}
	db.Close()
	if _, e = InspectAuditEnrollment(s.Dir, &w.config); e == nil {
		t.Fatal("incomplete P1 schema reviewed")
	}
	if _, e = EnrollAudit(s.Dir, &w.config, plan); e == nil {
		t.Fatal("incomplete P1 schema bound")
	}
	db, e = sqliteRead(filepath.Join(s.Dir, "management.sqlite"), false)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	var bindings int
	db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name='audit_trail_identity'").Scan(&bindings)
	if bindings != 0 {
		t.Fatal("failed enrollment changed witness binding")
	}
}
