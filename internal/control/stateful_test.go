package control

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

func statefulFixture(t *testing.T) (*Store, *witnessFixture) {
	t.Helper()
	f := newWitnessFixture(t)
	s := witnessedStore(t, f)
	if e := s.EnableStateful(); e != nil {
		t.Fatal(e)
	}
	s.Policy.Mechanisms = append(s.Policy.Mechanisms, 0x4032, 0x4033, 0x4034, 0x4036)
	return s, f
}

func TestStatefulHistoryDoesNotReserveManagementIdentityName(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	if _, err = s.Intent(statefulActor, "management:generate", "synthetic", 0); err != nil {
		t.Fatal(err)
	}
	if present, err := s.HasStatefulHistory(); err != nil || present {
		t.Fatal("ordinary identity name incorrectly requires stateful mode", err)
	}
	if _, err = s.Intent(statefulActor, statefulPrefix+"register:"+auditlog.Digest([]byte(t.Name()))+":LMS", "synthetic", 0x4032); err != nil {
		t.Fatal(err)
	}
	if present, err := s.HasStatefulHistory(); err != nil || !present {
		t.Fatal("stateful operation history failed to require its profile", err)
	}
}

func statefulRecoveryFixture(t *testing.T) (*witnessFixture, *Store, PlatformRestoreOptions, PlatformManifest, string) {
	t.Helper()
	source, _, _, options := platformFixture(t)
	source.DB.Close()
	w := newWitnessFixture(t)
	plan, e := InspectAuditEnrollment(source.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = EnrollAudit(source.Dir, &w.config, plan); e != nil {
		t.Fatal(e)
	}
	s, e := OpenWithAudit(source.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.EnableStateful(); e != nil {
		t.Fatal(e)
	}
	if e = s.SetStatefulBudgetPolicy(StatefulBudgetPolicy{LMSWarning: 12, LMSCritical: 6, XMSSWarning: 256, XMSSCritical: 128}); e != nil {
		t.Fatal(e)
	}
	s.Policy.Mechanisms = append(s.Policy.Mechanisms, 0x4032, 0x4033, 0x4034, 0x4036)
	raw, _ := json.Marshal(s.Policy)
	if _, e = s.DB.Exec("INSERT INTO settings(name,value) VALUES('policy',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", string(raw)); e != nil {
		t.Fatal(e)
	}
	id := auditlog.Digest([]byte(t.Name()))
	if statefulCall(t, s, "register", id).RV != 0 || statefulCall(t, s, "reserve", id).RV != 0 {
		t.Fatal("initial state failed")
	}
	s.DB.Close()
	key, e := privatefile.Read(options.IdentityFile)
	if e != nil {
		t.Fatal(e)
	}
	identity, e := age.ParseX25519Identity(strings.TrimSpace(string(key)))
	if e != nil {
		t.Fatal(e)
	}
	options.Archive = filepath.Join(filepath.Dir(options.Archive), "stateful.age")
	options.WitnessConfig = &w.config
	manifest, e := backupPlatformWithAudit(source.Dir, identity.Recipient().String(), options.Archive, fixtureInventory, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	if manifest.StatefulProfile != StatefulMode || manifest.Format != 2 {
		t.Fatal("stateful archive binding missing")
	}
	s, e = OpenWithAudit(source.Dir, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.DB.Close() })
	if e = s.EnableStateful(); e != nil {
		t.Fatal(e)
	}
	r := statefulCall(t, s, "reserve", id)
	if r.RV != 0 || r.Index != 1 {
		t.Fatal("post-snapshot index failed")
	}
	options.AuditJournal = filepath.Join(filepath.Dir(options.Archive), "stateful.jsonl")
	if e = ExportOfflineAudit(source.Dir, options.AuditJournal, &w.config); e != nil {
		t.Fatal(e)
	}
	return w, s, options, manifest, id
}

func TestStatefulFullRecoveryReplaysPostSnapshotReservations(t *testing.T) {
	w, source, options, _, id := statefulRecoveryFixture(t)
	receipt, e := restoreWitnessedPlatform(options, fixtureInventory)
	if e != nil {
		t.Fatal(e)
	}
	if receipt.StatefulProfile != StatefulMode {
		t.Fatal("recovery profile not identified")
	}
	if statefulCall(t, source, "reserve", id).RV == 0 {
		t.Fatal("old source signed after recovery")
	}
	s, e := OpenWithAudit(options.Target, &w.config)
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	if e = s.EnableStateful(); e != nil {
		t.Fatal(e)
	}
	if report, e := s.StatefulBudgets(); e != nil || report.Policy.LMSWarning != 12 || report.Policy.XMSSCritical != 128 {
		t.Fatal("restored budget thresholds differ", report, e)
	}
	r := statefulCall(t, s, "query", id)
	if r.RV != 0 || r.Index != 2 || r.Remaining != 30 {
		t.Fatal("restored snapshot rewound authoritative state")
	}
	r = statefulCall(t, s, "reserve", id)
	if r.RV != 0 || r.Index != 2 {
		t.Fatal("post-recovery index reused")
	}
}

func TestStatefulRecoveryRejectsIncompleteJournalAndWrongAuthority(t *testing.T) {
	for _, which := range []string{"missing-tail", "wrong-authority"} {
		t.Run(which, func(t *testing.T) {
			_, _, options, _, _ := statefulRecoveryFixture(t)
			if which == "missing-tail" {
				raw, e := os.ReadFile(options.AuditJournal)
				if e != nil {
					t.Fatal(e)
				}
				lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
				if e = os.WriteFile(options.AuditJournal, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				config := *options.WitnessConfig
				config.PublicKey = auditlog.Zero
				options.WitnessConfig = &config
			}
			if _, e := restoreWitnessedPlatform(options, fixtureInventory); e == nil {
				t.Fatal("unsafe recovery accepted")
			}
			if _, e := os.Stat(options.Target); !os.IsNotExist(e) {
				t.Fatal("rejected recovery published target")
			}
		})
	}
}
func statefulCall(t *testing.T, s *Store, action, id string) statefulReply {
	t.Helper()
	fn := "C_GetAttributeValue"
	mechanism := uint64(0)
	switch action {
	case "register":
		fn = "C_GenerateKeyPair"
		mechanism = 0x4032
	case "reserve":
		fn = "C_Sign"
		mechanism = 0x4033
	case "retire":
		fn = "C_DestroyObject"
	}
	c := Call{Function: fn, PID: os.Getpid(), Token: "stateful-token", Caller: "application", HasMechanism: mechanism != 0, Mechanism: mechanism}
	s.mu.Lock()
	grant, e := s.statefulGrant(c)
	s.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.mu.Lock(); delete(s.statefulGrants, grant); s.mu.Unlock() }()
	return s.statefulOperation(statefulRequest{PID: os.Getpid(), Lease: grant, Action: action, Token: c.Token, ID: id, Algorithm: "LMS", Capacity: 32})
}
func TestStatefulRequiresWitnessAndExactLease(t *testing.T) {
	s, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	if s.EnableStateful() == nil {
		t.Fatal("local mode admitted stateful signing")
	}
	s, f := statefulFixture(t)
	_ = f
	if statefulCall(t, s, "register", auditlog.Digest([]byte("a"))).RV != 0 {
		t.Fatal("registration failed")
	}
	if s.statefulOperation(statefulRequest{PID: os.Getpid(), Lease: auditlog.Digest([]byte("forged")), ID: auditlog.Digest([]byte("a")), Token: "stateful-token", Algorithm: "LMS", Capacity: 32, Action: "reserve"}).RV == 0 {
		t.Fatal("forged grant admitted")
	}
}

func TestStatefulMechanismsKnownButDisabledByDefault(t *testing.T) {
	p := DefaultPolicy()
	for _, m := range p.Mechanisms {
		if m >= 0x4032 && m <= 0x4036 {
			t.Fatal("stateful mechanism enabled by default")
		}
	}
	p.Mechanisms = append(p.Mechanisms, 0x4032, 0x4033, 0x4034, 0x4036)
	if e := ValidatePolicy(p); e != nil {
		t.Fatal("explicit stateful policy rejected", e)
	}
}

func TestStatefulAdmissionRequiresWritableCurrentAuthority(t *testing.T) {
	f := newWitnessFixture(t)
	s := witnessedStore(t, f)
	f.readOnly.Store(true)
	if s.EnableStateful() == nil || s.stateful {
		t.Fatal("read-only authority admitted stateful signing")
	}
	if statefulCall(t, s, "register", auditlog.Digest([]byte("not admitted"))).RV == 0 {
		t.Fatal("registration bypassed failed admission")
	}
}
func TestStatefulConcurrentReservationsQueriesAndExhaustion(t *testing.T) {
	s, _ := statefulFixture(t)
	id := auditlog.Digest([]byte("concurrency"))
	if statefulCall(t, s, "register", id).RV != 0 {
		t.Fatal("registration failed")
	}
	for i := 0; i < 3; i++ {
		r := statefulCall(t, s, "query", id)
		if r.RV != 0 || r.Index != 0 || r.Remaining != 32 {
			t.Fatal("metadata query consumed state")
		}
	}
	var wg sync.WaitGroup
	indices := make(chan uint64, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := statefulCall(t, s, "reserve", id)
			if r.RV != 0 {
				t.Error("reservation failed")
				return
			}
			indices <- r.Index
		}()
	}
	wg.Wait()
	close(indices)
	seen := map[uint64]bool{}
	for i := range indices {
		if seen[i] || i >= 32 {
			t.Fatal("OTS index reused or out of range")
		}
		seen[i] = true
	}
	if len(seen) != 32 {
		t.Fatal("reservation coverage missing")
	}
	if statefulCall(t, s, "reserve", id).RV != 0x203 {
		t.Fatal("exhausted key signed")
	}
	if statefulCall(t, s, "register", id).RV == 0 {
		t.Fatal("registration reset the counter")
	}
}
func TestStatefulLostAckBurnsIndexAndOutageCannotAllocate(t *testing.T) {
	s, f := statefulFixture(t)
	id := auditlog.Digest([]byte("lost ack"))
	if statefulCall(t, s, "register", id).RV != 0 {
		t.Fatal("registration failed")
	}
	f.lostAck.Store(true)
	if statefulCall(t, s, "reserve", id).RV == 0 {
		t.Fatal("lost ACK returned signing permission")
	}
	r := statefulCall(t, s, "reserve", id)
	if r.RV != 0 || r.Index != 1 {
		t.Fatal("lost-ACK index was reused")
	}
	f.unavailable.Store(true)
	if statefulCall(t, s, "reserve", id).RV == 0 {
		t.Fatal("outage admitted signing")
	}
	f.unavailable.Store(false)
	r = statefulCall(t, s, "reserve", id)
	if r.RV != 0 || r.Index != 2 {
		t.Fatal("pre-reservation outage changed durable authority")
	}
}
func TestStatefulRetirementAndPolicyRecheck(t *testing.T) {
	s, _ := statefulFixture(t)
	id := auditlog.Digest([]byte("retire"))
	if statefulCall(t, s, "register", id).RV != 0 {
		t.Fatal("registration failed")
	}
	if statefulCall(t, s, "retire", id).RV != 0 {
		t.Fatal("retirement failed")
	}
	if statefulCall(t, s, "reserve", id).RV == 0 {
		t.Fatal("retired key signed")
	}
	keys, e := s.readStatefulKeys()
	if e != nil || !keys[id].Retired {
		t.Fatal("retirement was not journal-bound")
	}
	s.Policy.Mechanisms = nil
	if statefulCall(t, s, "register", auditlog.Digest([]byte("denied"))).RV == 0 {
		t.Fatal("disallowed mechanism admitted")
	}
}
func TestStatefulClonedWriterAndRollbackAreFenced(t *testing.T) {
	s, f := statefulFixture(t)
	id := auditlog.Digest([]byte("clone"))
	if statefulCall(t, s, "register", id).RV != 0 {
		t.Fatal("registration failed")
	}
	directory := t.TempDir()
	snapshot := filepath.Join(directory, "management.sqlite")
	if _, e := s.DB.Exec("VACUUM INTO ?", snapshot); e != nil {
		t.Fatal(e)
	}
	clone, e := OpenWithAudit(directory, &f.config)
	if e != nil {
		t.Fatal(e)
	}
	defer clone.DB.Close()
	if e = clone.EnableStateful(); e != nil {
		t.Fatal(e)
	}
	clone.Policy = s.Policy
	if statefulCall(t, clone, "reserve", id).RV != 0 {
		t.Fatal("newly admitted writer reservation failed")
	}
	if statefulCall(t, s, "reserve", id).RV == 0 {
		t.Fatal("older writer reused the newly admitted writer's index")
	}
	r := statefulCall(t, clone, "reserve", id)
	if r.RV != 0 || r.Index != 1 {
		t.Fatal("new writer lost its durable high-water mark")
	}
	verifyWitnessedExport(t, clone, f)
}
