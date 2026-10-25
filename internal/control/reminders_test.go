package control

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRemindersDatesAndIsolation(t *testing.T) {
	s := testStore(t)
	secret, e := s.CreateIdentity("dev", "operator", 90*86400)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.Authenticate(secret)
	if e != nil {
		t.Fatal(e)
	}
	initial, e := s.RemindersAt(p, time.Now().Unix())
	if e != nil || initial.Preferences.Enabled || len(initial.Items) != 0 {
		t.Fatal(initial, e)
	}
	pref := ReminderPreferences{Enabled: true, CredentialEnabled: true, IntervalDays: 30, WarningDays: 7}
	if e = s.SetReminderPreferences(p.Name, pref); e != nil {
		t.Fatal(e)
	}
	now := time.Now().Unix()
	if e = s.AddPinReminder(p.Name, "token-one", 0); e != nil {
		t.Fatal(e)
	}
	report, e := s.RemindersAt(p, now)
	if e != nil || len(report.Items) != 2 {
		t.Fatal(report, e)
	}
	pin := report.Items[1]
	if pin.LastChangedAt != nil || !strings.Contains(pin.Basis, "unknown") {
		t.Fatal("fabricated PIN change", pin)
	}
	if pin.State != "scheduled" || pin.DueAt < now+29*86400 {
		t.Fatal(pin)
	}
	warning, _ := s.RemindersAt(p, pin.DueAt-7*86400)
	if warning.Items[1].State != "upcoming" {
		t.Fatal(warning)
	}
	due, _ := s.RemindersAt(p, pin.DueAt)
	if due.Items[1].State != "due" {
		t.Fatal(due)
	}
	other, _ := s.CreateIdentity("other", "operator", 90*86400)
	op, _ := s.Authenticate(other)
	own, _ := s.RemindersAt(op, now)
	if len(own.Items) != 0 {
		t.Fatal("leaked reminders")
	}
	if e = s.ConfirmPinReminder("other", "token-one"); e == nil {
		t.Fatal("confirmed someone else's reminder")
	}
	if e = s.ConfirmPinReminder(p.Name, "token-one"); e != nil {
		t.Fatal(e)
	}
	confirmed, _ := s.RemindersAt(p, now)
	if confirmed.Items[1].LastChangedAt == nil || !strings.Contains(confirmed.Items[1].Basis, "user-reported") {
		t.Fatal(confirmed)
	}
	if e = s.RecordPinChange("token-one"); e != nil {
		t.Fatal(e)
	}
	observed, _ := s.RemindersAt(p, now)
	if !strings.Contains(observed.Items[1].Basis, "management API") {
		t.Fatal(observed)
	}
	oldID := observed.Items[0].ID
	i := mustIssue(t, s, p.Name, "", "rotate", 90*86400)
	mustActivate(t, s, i)
	rotated, _ := s.RemindersAt(p, now)
	if rotated.Items[0].ID == oldID {
		t.Fatal("credential rotation did not refresh reminder identity")
	}
	s.DB.Close()
	reopened, e := Open(s.Dir)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.DB.Close()
	persisted, e := reopened.RemindersAt(p, now)
	if e != nil || len(persisted.Items) != 2 {
		t.Fatal(persisted, e)
	}
}
func TestReminderValidationAndExpiryClamp(t *testing.T) {
	s := testStore(t)
	secret, _ := s.CreateIdentity("short", "auditor", 86400)
	p, _ := s.Authenticate(secret)
	for _, pref := range []ReminderPreferences{{IntervalDays: 0}, {IntervalDays: 30, WarningDays: 30}, {IntervalDays: 366}} {
		if s.SetReminderPreferences(p.Name, pref) == nil {
			t.Fatal("invalid preferences accepted")
		}
	}
	if e := s.SetReminderPreferences(p.Name, ReminderPreferences{Enabled: true, CredentialEnabled: true, IntervalDays: 30, WarningDays: 7}); e != nil {
		t.Fatal(e)
	}
	r, e := s.RemindersAt(p, time.Now().Unix())
	if e != nil || len(r.Items) != 1 || r.Items[0].DueAt != *r.Items[0].ExpiresAt || r.Items[0].State != "upcoming" {
		t.Fatal(r, e)
	}
	if e = s.AddPinReminder(p.Name, "bad/token", 0); e == nil {
		t.Fatal("bad selector accepted")
	}
	if e = s.AddPinReminder(p.Name, "sample", time.Now().Unix()+400*86400); e == nil {
		t.Fatal("unbounded date accepted")
	}
}
func TestReminderHTTPRolesAndPrivateMetadata(t *testing.T) {
	s := testStore(t)
	operator, _ := s.CreateIdentity("operator", "operator", 86400)
	auditor, _ := s.CreateIdentity("auditor", "auditor", 86400)
	handler := (&Server{Store: s, Gateway: &Gateway{}}).Handler()
	call := func(token, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	pref := `{"enabled":true,"credential_enabled":true,"interval_days":30,"warning_days":7}`
	if w := call(auditor, "PUT", "/api/v1/reminders/preferences", pref); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := call(auditor, "POST", "/api/v1/reminders/pins", `{"token":"sample"}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call(operator, "PUT", "/api/v1/reminders/preferences", pref); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := call(operator, "POST", "/api/v1/reminders/pins", `{"token":"sample","pin":"never-send-a-pin"}`); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := call(operator, "POST", "/api/v1/reminders/pins", `{"token":"sample","first_due_at":1}`); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if w := call(operator, "POST", "/api/v1/reminders/pins", `{"token":"sample"}`); w.Code != 201 {
		t.Fatal(w.Code)
	}
	w := call(auditor, "GET", "/api/v1/reminders", "")
	if strings.Contains(w.Body.String(), "sample") {
		t.Fatal("another user's PIN reminder leaked")
	}
	if w = call(operator, "POST", "/api/v1/reminders/pins/sample/confirm", `{"confirm":"PIN_CHANGED"}`); w.Code != 200 {
		t.Fatal(w.Code)
	}
	events, _ := s.Events(100)
	b, _ := json.Marshal(events)
	if strings.Contains(string(b), "never-send-a-pin") {
		t.Fatal("secret-shaped input logged")
	}
	// Real audit persistence failure blocks preference mutations.
	s.DB.Exec("DROP TABLE audit")
	if w = call(operator, "PUT", "/api/v1/reminders/preferences", pref); w.Code != 503 {
		t.Fatal(w.Code)
	}
}
