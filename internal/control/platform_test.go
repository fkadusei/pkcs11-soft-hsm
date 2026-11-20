package control

import (
	"archive/tar"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/soft-hsm/internal/p11"
	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

func platformFixture(t *testing.T) (*Store, string, string, PlatformRestoreOptions) {
	t.Helper()
	s := testStore(t)
	admin, e := s.CreateIdentity("recover-admin", "administrator", 86400)
	if e != nil {
		t.Fatal(e)
	}
	operator, e := s.CreateIdentity("recover-operator", "operator", 86400)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.Authenticate(operator)
	if e != nil {
		t.Fatal(e)
	}
	cookie, _, e := s.NewSession(p)
	if e != nil {
		t.Fatal(e)
	}
	pending, e := s.IssueCredential("recover-operator", "", 86400, "rotate")
	if e != nil {
		t.Fatal(e)
	}
	_ = pending
	if e = s.SetReminderPreferences("recover-operator", ReminderPreferences{Enabled: true, CredentialEnabled: true, IntervalDays: 30, WarningDays: 7}); e != nil {
		t.Fatal(e)
	}
	if e = s.AddPinReminder("recover-operator", "proof-token", 0); e != nil {
		t.Fatal(e)
	}
	_, e = s.DB.Exec("INSERT INTO lockouts VALUES('proof-token',1,2)")
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.DB.Exec("INSERT INTO progress VALUES('recover-operator','first-operation')")
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(s.Dir, "live", "tokens", "fixture-token")
	if e = os.MkdirAll(root, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(root, "proof.object"), []byte("engine-object-fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	directory := t.TempDir()
	identity, e := age.GenerateX25519Identity()
	if e != nil {
		t.Fatal(e)
	}
	key := filepath.Join(directory, "identity")
	if e = privatefile.Write(key, []byte(identity.String()+"\n")); e != nil {
		t.Fatal(e)
	}
	options := PlatformRestoreOptions{Archive: filepath.Join(directory, "platform.age"), IdentityFile: key, Target: filepath.Join(directory, "recovered"), Administrator: "recover-admin", CredentialOutput: filepath.Join(directory, "administrator.key")}
	return s, admin, cookie, options
}
func fixtureInventory(*Store, string) ([]p11.Token, error) {
	return []p11.Token{{Serial: "proof-token", Label: "proof", Initialized: true}}, nil
}
func fixtureBackup(t *testing.T, s *Store, o PlatformRestoreOptions) PlatformManifest {
	t.Helper()
	raw, e := privatefile.Read(o.IdentityFile)
	if e != nil {
		t.Fatal(e)
	}
	key, e := age.ParseX25519Identity(strings.TrimSpace(string(raw)))
	if e != nil {
		t.Fatal(e)
	}
	m, e := backupPlatform(s.Dir, key.Recipient().String(), o.Archive, fixtureInventory)
	if e != nil {
		t.Fatal(e)
	}
	return m
}
func TestPlatformCompleteColdRecovery(t *testing.T) {
	s, old, cookie, options := platformFixture(t)
	pending, e := s.IssueCredential("recover-operator", "", 3600, "rotate")
	if e != nil {
		t.Fatal(e)
	}
	partition, e := NewPartitionRuntime(s, "alpha", "/run/gateway", "/module", []string{"signer"})
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.DB.Exec("INSERT INTO application_grants VALUES('signer','old-generation',9999999999,'active')")
	if e != nil {
		t.Fatal(e)
	}
	sourceMeta, e := s.CredentialMetadata("recover-admin")
	if e != nil {
		t.Fatal(e)
	}
	manifest := fixtureBackup(t, s, options)
	receipt, e := restorePlatform(options, fixtureInventory)
	if e != nil {
		t.Fatal(e)
	}
	if receipt.PartitionUID != partition.UID || receipt.SnapshotAuditThrough != manifest.AuditThrough || !receipt.CredentialsInvalidated {
		t.Fatal(receipt)
	}
	recovered, e := Open(options.Target)
	if e != nil {
		t.Fatal(e)
	}
	defer recovered.DB.Close()
	if _, e = recovered.Authenticate(old); e == nil {
		t.Fatal("snapshot credential reactivated")
	}
	if _, e = recovered.Cookie(cookie); e == nil {
		t.Fatal("snapshot cookie reactivated")
	}
	if _, e = recovered.ActivateCredential(pending.ID, pending.Credential); e == nil {
		t.Fatal("snapshot issue reactivated")
	}
	fresh, e := privatefile.Read(options.CredentialOutput)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = recovered.Authenticate(strings.TrimSpace(string(fresh))); e != nil {
		t.Fatal("saved recovery credential rejected", e)
	}
	other, _ := recovered.CredentialMetadata("recover-operator")
	if other.Status != "revoked" || other.Role != "operator" {
		t.Fatal(other)
	}
	var failures, preferences, progress int
	var grantState string
	_ = recovered.DB.QueryRow("SELECT failures FROM lockouts WHERE token='proof-token'").Scan(&failures)
	_ = recovered.DB.QueryRow("SELECT COUNT(*) FROM pin_reminders WHERE owner='recover-operator'").Scan(&preferences)
	_ = recovered.DB.QueryRow("SELECT COUNT(*) FROM progress WHERE name='recover-operator'").Scan(&progress)
	_ = recovered.DB.QueryRow("SELECT state FROM application_grants WHERE name='signer'").Scan(&grantState)
	if failures != 2 || preferences != 1 || progress != 1 || grantState != "revoked" {
		t.Fatal(failures, preferences, progress, grantState)
	}
	var historical int
	_ = recovered.DB.QueryRow("SELECT COUNT(*) FROM audit WHERE id<=?", manifest.AuditThrough).Scan(&historical)
	if historical != int(manifest.AuditThrough) {
		t.Fatal("audit history lost")
	}
	if raw, e := os.ReadFile(filepath.Join(options.Target, "live", "tokens", "fixture-token", "proof.object")); e != nil || string(raw) != "engine-object-fixture" {
		t.Fatal("engine object changed", e)
	}
	if _, e = os.Stat(filepath.Join(options.Target, "bootstrap-admin.key")); !os.IsNotExist(e) {
		t.Fatal("bootstrap plaintext copied")
	}
	after, _ := s.CredentialMetadata("recover-admin")
	if after.Generation != sourceMeta.Generation {
		t.Fatal("source credential changed")
	}
	if _, e = s.Authenticate(old); e != nil {
		t.Fatal("source access changed")
	}
	if _, e = restorePlatform(options, fixtureInventory); e == nil {
		t.Fatal("existing store overwritten")
	}
}
func TestPlatformBackupRefusesLiveOrIncompleteStore(t *testing.T) {
	s, _, _, options := platformFixture(t)
	raw, _ := privatefile.Read(options.IdentityFile)
	key, _ := age.ParseX25519Identity(strings.TrimSpace(string(raw)))
	lock, e := LockData(s.Dir)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = backupPlatform(s.Dir, key.Recipient().String(), options.Archive, fixtureInventory); e == nil {
		t.Fatal("live store captured")
	}
	lock.Close()
	os.Mkdir(filepath.Join(s.Dir, "live", "tokens.previous"), 0700)
	if _, e = backupPlatform(s.Dir, key.Recipient().String(), options.Archive, fixtureInventory); e == nil {
		t.Fatal("incomplete activation captured")
	}
}
func TestPlatformCorruptionAndUnknownSchemaNeverActivate(t *testing.T) {
	for _, kind := range []string{"corruption", "wrong-key", "unknown-schema", "incompatible", "traversal", "link", "missing-file"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _, options := platformFixture(t)
			manifest := fixtureBackup(t, s, options)
			rawKey, _ := privatefile.Read(options.IdentityFile)
			identity, _ := age.ParseX25519Identity(strings.TrimSpace(string(rawKey)))
			if kind == "corruption" {
				raw, _ := os.ReadFile(options.Archive)
				raw[len(raw)-1] ^= 1
				os.WriteFile(options.Archive, raw, 0600)
			}
			if kind == "wrong-key" {
				wrong, _ := age.GenerateX25519Identity()
				os.WriteFile(options.IdentityFile, []byte(wrong.String()), 0600)
			}
			if kind == "unknown-schema" {
				_, e := s.DB.Exec("CREATE TRIGGER untrusted AFTER INSERT ON progress BEGIN DELETE FROM identities; END")
				if e != nil {
					t.Fatal(e)
				}
				os.Remove(options.Archive)
				if _, e = backupPlatform(s.Dir, identity.Recipient().String(), options.Archive, fixtureInventory); e == nil {
					t.Fatal("unknown schema accepted for backup")
				}
				return
			}
			if kind == "incompatible" || kind == "traversal" || kind == "link" || kind == "missing-file" {
				os.Remove(options.Archive)
				file, e := os.OpenFile(options.Archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				encrypted, _ := age.Encrypt(file, identity.Recipient())
				writer := tar.NewWriter(encrypted)
				if kind == "incompatible" {
					manifest.Engine = "unknown"
				}
				if kind == "traversal" {
					manifest.Files[0].Path = "../management.sqlite"
				}
				raw, _ := json.Marshal(manifest)
				writer.WriteHeader(&tar.Header{Name: "manifest.json", Size: int64(len(raw)), Mode: 0600})
				writer.Write(raw)
				if kind == "link" {
					writer.WriteHeader(&tar.Header{Name: "management.sqlite", Typeflag: tar.TypeSymlink, Linkname: "/data/management.sqlite", Mode: 0600})
				}
				writer.Close()
				encrypted.Close()
				file.Close()
			}
			called := false
			validator := func(*Store, string) ([]p11.Token, error) { called = true; return fixtureInventory(nil, "") }
			if _, e := restorePlatform(options, validator); e == nil {
				t.Fatal("unsafe archive accepted")
			}
			if called {
				t.Fatal("provider started before archive validation")
			}
			if _, e := os.Lstat(options.Target); !os.IsNotExist(e) {
				t.Fatal("failed archive activated")
			}
			if _, e := os.Lstat(options.CredentialOutput); !os.IsNotExist(e) {
				t.Fatal("failed archive issued credential")
			}
		})
	}
}
func TestPlatformManifestRejectsDuplicateFields(t *testing.T) {
	if e := uniqueJSON([]byte(`{"kind":"one","kind":"two"}`)); e == nil {
		t.Fatal("duplicate field accepted")
	}
}

func TestPlatformExclusiveActivationRefusesConcurrentTargets(t *testing.T) {
	for _, populated := range []bool{false, true} {
		parent := t.TempDir()
		stage := filepath.Join(parent, "staging")
		target := filepath.Join(parent, "target")
		if e := os.Mkdir(stage, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Mkdir(target, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(stage, "new"), []byte("new"), 0600); e != nil {
			t.Fatal(e)
		}
		if populated {
			if e := os.WriteFile(filepath.Join(target, "keep"), []byte("existing"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		if e := activatePlatform(stage, target); e == nil {
			t.Fatal("concurrent target overwritten")
		}
		if _, e := os.Stat(filepath.Join(stage, "new")); e != nil {
			t.Fatal("staged data lost")
		}
		if populated {
			raw, e := os.ReadFile(filepath.Join(target, "keep"))
			if e != nil || string(raw) != "existing" {
				t.Fatal("existing data replaced", e)
			}
		}
	}
}

func TestPlatformColdRecoveryDoesNotReviveScannerAccess(t *testing.T) {
	s, _, _, options := platformFixture(t)
	fingerprint := strings.Repeat("a", 64)
	issue, e := s.IssueScanner("snapshot-scanner", fingerprint, []string{scannerProbeScope}, 3600, true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.ActivateScanner(issue.Name, issue.ID, issue.Credential); e != nil {
		t.Fatal(e)
	}
	fixtureBackup(t, s, options)
	if _, e = restorePlatform(options, fixtureInventory); e != nil {
		t.Fatal(e)
	}
	recovered, e := Open(options.Target)
	if e != nil {
		t.Fatal(e)
	}
	defer recovered.DB.Close()
	if _, _, e = recovered.authenticateScanner(issue.Credential, fingerprint); e == nil {
		t.Fatal("archived machine credential revived")
	}
	if _, _, e = s.authenticateScanner(issue.Credential, fingerprint); e != nil {
		t.Fatal("source scanner authority changed", e)
	}
}
