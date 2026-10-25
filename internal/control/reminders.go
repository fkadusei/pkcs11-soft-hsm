package control

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type ReminderPreferences struct {
	Enabled           bool  `json:"enabled"`
	CredentialEnabled bool  `json:"credential_enabled"`
	IntervalDays      int   `json:"interval_days"`
	WarningDays       int   `json:"warning_days"`
	StartedAt         int64 `json:"started_at"`
}
type RotationReminder struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	Token         string `json:"token,omitempty"`
	DueAt         int64  `json:"due_at"`
	ExpiresAt     *int64 `json:"expires_at,omitempty"`
	State         string `json:"state"`
	Basis         string `json:"basis"`
	LastChangedAt *int64 `json:"last_changed_at"`
	Message       string `json:"message"`
}
type ReminderReport struct {
	Version     int                 `json:"version"`
	Owner       string              `json:"owner"`
	GeneratedAt int64               `json:"generated_at"`
	Preferences ReminderPreferences `json:"preferences"`
	Items       []RotationReminder  `json:"items"`
}

func (s *Store) migrateReminders() error {
	_, e := s.DB.Exec(`CREATE TABLE IF NOT EXISTS reminder_preferences(owner TEXT PRIMARY KEY REFERENCES identities(name) ON DELETE CASCADE,enabled INTEGER NOT NULL,credential_enabled INTEGER NOT NULL,interval_days INTEGER NOT NULL,warning_days INTEGER NOT NULL,started_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS pin_reminders(owner TEXT NOT NULL REFERENCES identities(name) ON DELETE CASCADE,token TEXT NOT NULL,started_at INTEGER NOT NULL,first_due_at INTEGER NOT NULL,confirmed_at INTEGER,PRIMARY KEY(owner,token));
 CREATE TABLE IF NOT EXISTS pin_changes(token TEXT PRIMARY KEY,changed_at INTEGER NOT NULL);`)
	return e
}
func (s *Store) ReminderPreferences(owner string) (ReminderPreferences, error) {
	p := ReminderPreferences{IntervalDays: 30, WarningDays: 7, CredentialEnabled: true}
	e := s.DB.QueryRow("SELECT enabled,credential_enabled,interval_days,warning_days,started_at FROM reminder_preferences WHERE owner=?", owner).Scan(&p.Enabled, &p.CredentialEnabled, &p.IntervalDays, &p.WarningDays, &p.StartedAt)
	if e == sql.ErrNoRows {
		return p, nil
	}
	return p, e
}
func (s *Store) SetReminderPreferences(owner string, p ReminderPreferences) error {
	if p.IntervalDays < 1 || p.IntervalDays > 365 || p.WarningDays < 0 || p.WarningDays >= p.IntervalDays {
		return errors.New("interval_days must be 1..365; warning_days must be nonnegative and less than the interval")
	}
	started := int64(0)
	if p.Enabled {
		started = time.Now().Unix()
	}
	_, e := s.DB.Exec(`INSERT INTO reminder_preferences(owner,enabled,credential_enabled,interval_days,warning_days,started_at) VALUES(?,?,?,?,?,?) ON CONFLICT(owner) DO UPDATE SET enabled=excluded.enabled,credential_enabled=excluded.credential_enabled,interval_days=excluded.interval_days,warning_days=excluded.warning_days,started_at=CASE WHEN reminder_preferences.started_at=0 AND excluded.enabled=1 THEN excluded.started_at ELSE reminder_preferences.started_at END`, owner, p.Enabled, p.CredentialEnabled, p.IntervalDays, p.WarningDays, started)
	return e
}
func (s *Store) AddPinReminder(owner, token string, due int64) error {
	now := time.Now().Unix()
	if !identifier.MatchString(token) || due < 0 || due != 0 && (due < now-366*86400 || due > now+366*86400) {
		return errors.New("invalid token selector or first_due_at outside the one-year scheduling range")
	}
	_, e := s.DB.Exec("INSERT INTO pin_reminders(owner,token,started_at,first_due_at) VALUES(?,?,?,?)", owner, token, now, due)
	if e != nil {
		return errors.New("PIN reminder already exists or persistence unavailable")
	}
	return nil
}
func (s *Store) RemovePinReminder(owner, token string) error {
	_, e := s.DB.Exec("DELETE FROM pin_reminders WHERE owner=? AND token=?", owner, token)
	return e
}
func (s *Store) ConfirmPinReminder(owner, token string) error {
	r, e := s.DB.Exec("UPDATE pin_reminders SET confirmed_at=? WHERE owner=? AND token=?", time.Now().Unix(), owner, token)
	if e != nil {
		return e
	}
	n, _ := r.RowsAffected()
	if n != 1 {
		return errors.New("PIN reminder not found")
	}
	return nil
}

// A fact about a successful managed user-PIN change. No PIN or PIN hash is retained.
func (s *Store) RecordPinChange(token string) error {
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("INSERT INTO pin_changes(token,changed_at) VALUES(?,?) ON CONFLICT(token) DO UPDATE SET changed_at=excluded.changed_at", token, time.Now().Unix()); e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE pin_reminders SET confirmed_at=NULL WHERE token=?", token); e != nil {
		return e
	}
	return tx.Commit()
}

func reminderState(now, due int64, warning int) string {
	if now >= due {
		return "due"
	}
	if now >= due-int64(warning)*86400 {
		return "upcoming"
	}
	return "scheduled"
}
func (s *Store) RemindersAt(p Principal, now int64) (ReminderReport, error) {
	prefs, e := s.ReminderPreferences(p.Name)
	out := ReminderReport{Version: 1, Owner: p.Name, GeneratedAt: now, Preferences: prefs, Items: []RotationReminder{}}
	if e != nil {
		return out, e
	}
	if !prefs.Enabled {
		return out, nil
	}
	if prefs.CredentialEnabled {
		m, e := s.CredentialMetadata(p.Name)
		if e != nil {
			return out, e
		}
		baseline := prefs.StartedAt
		basis := "tracking started; original credential rotation date unknown"
		var changed *int64
		if m.ExpiresAt != nil && m.ActivatedAt != nil {
			baseline = *m.ActivatedAt
			changed = m.ActivatedAt
			basis = "credential activation recorded by the service"
		}
		due := baseline + int64(prefs.IntervalDays)*86400
		if m.ExpiresAt != nil && *m.ExpiresAt < due {
			due = *m.ExpiresAt
		}
		out.Items = append(out.Items, RotationReminder{ID: fmt.Sprintf("credential:%s:%d:%d", p.Name, m.Generation, due), Kind: "credential", DueAt: due, ExpiresAt: m.ExpiresAt, State: reminderState(now, due, prefs.WarningDays), Basis: basis, LastChangedAt: changed, Message: "Rotate your individual management credential; token PINs are separate."})
	}
	// Auditors may track their own management credential, not user-PIN work.
	if !can(p.Role, "operate") {
		return out, nil
	}
	rows, e := s.DB.Query(`SELECT r.token,r.started_at,r.first_due_at,r.confirmed_at,c.changed_at FROM pin_reminders r LEFT JOIN pin_changes c ON c.token=r.token WHERE r.owner=? ORDER BY r.token`, p.Name)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var token string
		var started, first int64
		var confirmed, observed sql.NullInt64
		if e = rows.Scan(&token, &started, &first, &confirmed, &observed); e != nil {
			return out, e
		}
		basis := "tracking started; previous user-PIN change date unknown"
		due := started + int64(prefs.IntervalDays)*86400
		var changed *int64
		if first != 0 {
			due = first
			basis = "manually scheduled; previous user-PIN change date unknown"
		}
		if observed.Valid && (first == 0 || observed.Int64 >= started) {
			v := observed.Int64
			changed = &v
			basis = "successful user-PIN change recorded through the management API"
		}
		if confirmed.Valid && (changed == nil || confirmed.Int64 >= *changed) {
			v := confirmed.Int64
			changed = &v
			basis = "user-reported PIN change; not independently verified"
		}
		if changed != nil {
			due = *changed + int64(prefs.IntervalDays)*86400
		}
		out.Items = append(out.Items, RotationReminder{ID: fmt.Sprintf("pin:%s:%d", token, due), Kind: "token_pin", Token: token, DueAt: due, State: reminderState(now, due, prefs.WarningDays), Basis: basis, LastChangedAt: changed, Message: "Change this token's normal-user PIN through the approved workflow."})
	}
	return out, rows.Err()
}
