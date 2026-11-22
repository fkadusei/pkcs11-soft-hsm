package retentionbudget

import "testing"

func TestDefaultsAndBoundaryBudgets(t *testing.T) {
	s, e := Normalize(0, 0, 0, 0)
	if e != nil || s.IntervalSeconds != 5 || s.StaleSeconds != 30 || s.MaxLagRecords != 128 || s.MaxBytes != 256<<20 {
		t.Fatal("default contract changed")
	}
	if _, e = Normalize(1, 3, 1, 256<<10); e != nil {
		t.Fatal(e)
	}
	if _, e = Normalize(300, 3600, 100000, 1<<30); e != nil {
		t.Fatal(e)
	}
}
func TestUnsafeResourceAndStalenessBudgetsReject(t *testing.T) {
	for _, v := range []Settings{{-1, 30, 128, 256 << 20}, {301, 3600, 128, 256 << 20}, {10, 29, 128, 256 << 20}, {5, 3601, 128, 256 << 20}, {5, 30, -1, 256 << 20}, {5, 30, 100001, 256 << 20}, {5, 30, 128, 1}, {5, 30, 128, (1 << 30) + 1}} {
		if _, e := Normalize(v.IntervalSeconds, v.StaleSeconds, v.MaxLagRecords, v.MaxBytes); e == nil {
			t.Fatal("unsafe budget accepted")
		}
	}
}
