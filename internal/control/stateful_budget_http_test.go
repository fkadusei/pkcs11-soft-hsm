package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStatefulBudgetManagementRolesAndAuthorityFailure(t *testing.T) {
	s, f := statefulFixture(t)
	for _, role := range []string{"auditor", "operator", "administrator"} {
		if _, err := s.DB.Exec("INSERT INTO identities(name,role,hash) VALUES(?,?,?)", role, role, Hash(role)); err != nil {
			t.Fatal(err)
		}
	}
	handler := (&Server{Store: s, Gateway: &Gateway{}}).Handler()
	call := func(role, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if role != "" {
			r.Header.Set("Authorization", "Bearer "+role)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	path := "/api/v1/stateful/budgets"
	if w := call("", "GET", path, ""); w.Code != http.StatusUnauthorized {
		t.Fatal("unauthenticated budget access", w.Code)
	}
	for _, role := range []string{"auditor", "operator", "administrator"} {
		w := call(role, "GET", path, "")
		if w.Code != 200 {
			t.Fatal("authorized metadata read failed", role, w.Code)
		}
		var report StatefulBudgetReport
		if json.Unmarshal(w.Body.Bytes(), &report) != nil || !report.Enabled {
			t.Fatal("invalid budget report")
		}
	}
	policy := `{"lms_warning":12,"lms_critical":6,"xmss_warning":256,"xmss_critical":128}`
	for _, role := range []string{"auditor", "operator"} {
		if w := call(role, "PUT", path+"/policy", policy); w.Code != 403 {
			t.Fatal("role changed thresholds", role, w.Code)
		}
	}
	if w := call("administrator", "PUT", path+"/policy", policy); w.Code != 200 {
		t.Fatal("administrator threshold update failed", w.Code)
	}
	if w := call("administrator", "PUT", path+"/policy", `{"lms_warning":32,"lms_critical":6,"xmss_warning":256,"xmss_critical":128}`); w.Code != 422 {
		t.Fatal("invalid thresholds accepted", w.Code)
	}
	f.unavailable.Store(true)
	if w := call("auditor", "GET", path, ""); w.Code != 503 {
		t.Fatal("unavailable witness returned a budget", w.Code)
	}
}
