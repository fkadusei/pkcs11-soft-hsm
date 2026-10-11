package control

import (
	"database/sql"
	"encoding/json"
	"example.com/soft-hsm/internal/p11"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeUsageRetainsHistoryAndSeparatesQueries(t *testing.T) {
	s := testStore(t)
	add := func(fn string, mechanism uint64, status string, rv uint64, execution *bool) {
		t.Helper()
		id, e := s.Intent("app:1", fn, "serial", mechanism)
		if e != nil {
			t.Fatal(e)
		}
		if e = s.CompleteExecution(id, status, rv, "", execution); e != nil {
			t.Fatal(e)
		}
	}
	yes, no := true, false
	add("C_Sign", 29, "completed", 0, &yes)
	add("C_Sign", 29, "completed", 0, &no)
	add("C_Sign", 29, "completed", 0, nil)
	add("C_Sign", 29, "denied", 0x70, nil)
	add("C_Sign", 29, "completed", 0xc0, nil)
	add("C_Sign", 29, "unresolved", 0, nil)
	add("C_GenerateKeyPair", 15, "completed", 0, nil)
	add("C_Sign", 0x80009999, "completed", 0, &yes)
	for i := 0; i < 300; i++ {
		add("C_GetInfo", 0, "completed", 0, nil)
	}
	add("C_SignInit", 29, "completed", 0, nil)
	add("management:GET /api/v1/probe", 0, "completed", 200, nil)
	report, e := s.AlgorithmUsage()
	if e != nil {
		t.Fatal(e)
	}
	if report.Retained != 310 || len(report.Entries) != 3 {
		t.Fatalf("wrong history: %+v", report)
	}
	for _, u := range report.Entries {
		switch u.ID {
		case 29:
			if u.Confirmed != 1 || u.Queries != 1 || u.Unclassified != 1 || u.Denied != 1 || u.Failed != 1 || u.Unresolved != 1 || u.Inferred != 0 || u.Name != "ML-DSA signatures" {
				t.Fatalf("wrong separation: %+v", u)
			}
		case 15:
			if u.Confirmed != 1 || u.Inferred != 1 || u.Unclassified != 0 {
				t.Fatalf("wrong unambiguous legacy inference: %+v", u)
			}
		default:
			if !strings.Contains(u.Name, "Unknown mechanism") || u.Confirmed != 1 {
				t.Fatalf("unknown identifier was fabricated: %+v", u)
			}
		}
	}
}
func TestAuditExecutionMigrationPreservesOldRows(t *testing.T) {
	dir := t.TempDir()
	db, e := sql.Open("sqlite3", filepath.Join(dir, "management.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	_, e = db.Exec(`CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL,actor TEXT NOT NULL,function TEXT NOT NULL,token TEXT NOT NULL,mechanism INTEGER NOT NULL,status TEXT NOT NULL,rv INTEGER NOT NULL DEFAULT 0,reason TEXT NOT NULL DEFAULT ''); INSERT INTO audit(at,actor,function,token,mechanism,status) VALUES('2026-01-01','app','C_Sign','serial',29,'completed')`)
	if e != nil {
		t.Fatal(e)
	}
	db.Close()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	events, e := s.Events(1)
	if e != nil || len(events) != 1 || events[0].Executed != nil {
		t.Fatalf("historical execution invented: %+v %v", events, e)
	}
	s.DB.Close()
	s, e = Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	report, e := s.AlgorithmUsage()
	if e != nil || report.Entries[0].Confirmed != 0 || report.Entries[0].Unclassified != 1 {
		t.Fatalf("migration changed legacy evidence: %+v %v", report, e)
	}
}
func TestProbePrivateInventoryAuthorization(t *testing.T) {
	s := testStore(t)
	_, e := s.DB.Exec("INSERT INTO identities VALUES('reviewer','auditor',?)", Hash("reviewer"))
	if e != nil {
		t.Fatal(e)
	}
	handler := (&Server{Store: s, Gateway: &Gateway{}}).Handler()
	req := httptest.NewRequest("POST", "/api/v1/probe", strings.NewReader(`{"token":"serial","pin":"never-log-this-pin"}`))
	req.Header.Set("Authorization", "Bearer reviewer")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != 403 {
		t.Fatalf("auditor accessed authenticated inventory: %d", response.Code)
	}
	events, e := s.Events(5)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), "never-log-this-pin") || events[0].Status != "denied" {
		t.Fatal("authorization/PIN audit boundary failed")
	}
}
func TestKeyCountsUseTypeClassAndPQCParameters(t *testing.T) {
	tokens := []p11.DiscoveryToken{{Token: p11.Token{Serial: "token"}, Keys: []p11.Key{
		{Type: 0x49, Class: "public", ParameterSet: "768"}, {Type: 0x49, Class: "private", ParameterSet: "768"},
		{Type: 0x4a, Class: "private", ParameterSet: "65"}, {Type: 0x4a, Class: "private", ParameterSet: "87"},
		{Type: 0x10, Class: "secret", Bits: 256}, {Class: "certificate"},
	}}}
	counts := keyCounts(tokens)
	if len(counts) != 5 {
		t.Fatalf("pair components or parameter sets collapsed: %+v", counts)
	}
	for _, k := range counts {
		if k.Objects != 1 || k.Algorithm == "" {
			t.Fatalf("inaccurate key inventory: %+v", k)
		}
	}
}
