package control

import (
	"testing"

	"example.com/soft-hsm/internal/auditlog"
)

func TestStatefulBudgetThresholdsDoNotSpendIndices(t *testing.T) {
	s, _ := statefulFixture(t)
	id := auditlog.Digest([]byte(t.Name()))
	if r := statefulCall(t, s, "register", id); r.RV != 0 {
		t.Fatal("registration failed", r.RV)
	}
	check := func(state string, remaining, next uint64) {
		t.Helper()
		r, e := s.StatefulBudgets()
		if e != nil || !r.Enabled || len(r.Keys) != 1 || r.Keys[0].State != state ||
			r.Keys[0].RemainingSignatures != remaining || r.Keys[0].NextIndex != next {
			t.Fatalf("budget state %q remaining %d next %d: %+v %v", state, remaining, next, r, e)
		}
	}
	check("healthy", 32, 0)
	p := DefaultStatefulBudgetPolicy()
	p.LMSWarning, p.LMSCritical = 31, 30
	if e := s.SetStatefulBudgetPolicy(p); e != nil {
		t.Fatal(e)
	}
	check("healthy", 32, 0)
	if r := statefulCall(t, s, "reserve", id); r.RV != 0 {
		t.Fatal("first reservation failed", r.RV)
	}
	check("warning", 31, 1)
	if r := statefulCall(t, s, "reserve", id); r.RV != 0 {
		t.Fatal("second reservation failed", r.RV)
	}
	check("critical", 30, 2)
	if r := statefulCall(t, s, "retire", id); r.RV != 0 {
		t.Fatal("retirement failed", r.RV)
	}
	check("retired", 0, 2)
	if r := statefulCall(t, s, "reserve", id); r.RV != 0x203 {
		t.Fatal("retired key signed", r.RV)
	}
}

func TestStatefulBudgetRejectsInvalidPolicyAndUnavailableAuthority(t *testing.T) {
	s, _ := statefulFixture(t)
	before, e := s.StatefulBudgets()
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range []StatefulBudgetPolicy{
		{LMSWarning: 32, LMSCritical: 4, XMSSWarning: 128, XMSSCritical: 64},
		{LMSWarning: 8, LMSCritical: 8, XMSSWarning: 128, XMSSCritical: 64},
		{LMSWarning: 8, LMSCritical: 4, XMSSWarning: 1024, XMSSCritical: 64},
		{LMSWarning: 8, LMSCritical: 4, XMSSWarning: 128, XMSSCritical: 0},
	} {
		if s.SetStatefulBudgetPolicy(p) == nil {
			t.Fatal("invalid threshold accepted", p)
		}
	}
	after, e := s.StatefulBudgets()
	if e != nil || after.Policy != before.Policy {
		t.Fatal("invalid threshold changed policy", e)
	}
	s.Faults.AuditUnavailable = true
	if _, e = s.StatefulBudgets(); e == nil {
		t.Fatal("outage returned a healthy budget")
	}
	if e = s.SetStatefulBudgetPolicy(DefaultStatefulBudgetPolicy()); e == nil {
		t.Fatal("outage changed budget policy")
	}
}

func TestStatefulBudgetLocalModeIsDisabled(t *testing.T) {
	s, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	r, e := s.StatefulBudgets()
	if e != nil || r.Enabled || len(r.Keys) != 0 {
		t.Fatal("local mode exposed stateful budget", r, e)
	}
	if s.SetStatefulBudgetPolicy(DefaultStatefulBudgetPolicy()) == nil {
		t.Fatal("local mode accepted stateful budget configuration")
	}
}
