package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"example.com/soft-hsm/internal/auditlog"
)

const auditTrailSchema = `CREATE TABLE audit_trail_identity(id INTEGER PRIMARY KEY CHECK(id=1),profile TEXT NOT NULL,stream TEXT NOT NULL,public_key TEXT NOT NULL,acknowledged INTEGER NOT NULL);
CREATE TABLE audit_trail(sequence INTEGER PRIMARY KEY,audit_id INTEGER NOT NULL,hash TEXT NOT NULL,record TEXT NOT NULL);`

func (s *Store) initAuditTrail(config *auditlog.Config) error {
	var enrolled int
	if e := s.DB.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='audit_trail_identity'").Scan(&enrolled); e != nil {
		return e
	}
	if config == nil {
		if enrolled != 0 {
			return errors.New("witness-bound store requires its original witness configuration; local fallback forbidden")
		}
		return nil
	}
	client, e := auditlog.NewClient(*config)
	if e != nil {
		return e
	}
	if enrolled == 0 {
		var historical int
		if e = s.DB.QueryRow("SELECT COUNT(*) FROM audit").Scan(&historical); e != nil {
			return e
		}
		if historical != 0 {
			return errors.New("witness enrollment requires fresh audit storage; existing lab adoption is a separate migration gate")
		}
		head, e := client.Head()
		if e != nil {
			return e
		}
		if head.Sequence != 0 || head.Head != auditlog.Zero {
			return errors.New("new audit storage cannot replace a witnessed stream")
		}
		tx, e := s.DB.Begin()
		if e != nil {
			return e
		}
		defer tx.Rollback()
		if _, e = tx.Exec(auditTrailSchema); e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT INTO audit_trail_identity VALUES(1,?,?,?,0)", auditlog.Profile, config.Stream, config.PublicKey); e != nil {
			return e
		}
		if e = tx.Commit(); e != nil {
			return e
		}
	}
	var profile, stream, pin string
	if e = s.DB.QueryRow("SELECT profile,stream,public_key FROM audit_trail_identity WHERE id=1").Scan(&profile, &stream, &pin); e != nil {
		return e
	}
	if profile != auditlog.Profile || stream != config.Stream || pin != config.PublicKey {
		return errors.New("witness identity differs from bound audit storage")
	}
	s.auditClient = client
	if e = s.verifyAuditTrailLocked(); e != nil {
		return e
	}
	return s.flushAuditTrailLocked()
}

type rowQuerier interface{ QueryRow(string, ...any) *sql.Row }

func readAuditEvent(query rowQuerier, id int64, key bool) (Event, error) {
	var event Event
	e := query.QueryRow("SELECT id,at,actor,function,token,mechanism,status,rv,reason,executed FROM audit WHERE id=?", id).Scan(&event.ID, &event.At, &event.Actor, &event.Function, &event.Token, &event.Mechanism, &event.Status, &event.RV, &event.Reason, &event.Executed)
	if e != nil {
		return event, e
	}
	if key {
		var exists int
		if e = query.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='key_operation_audit'").Scan(&exists); e != nil {
			return event, e
		}
		if exists != 0 {
			e = query.QueryRow("SELECT key_id,epoch FROM key_operation_audit WHERE audit_id=?", id).Scan(&event.LogicalKeyID, &event.LogicalKeyEpoch)
			if e != nil && e != sql.ErrNoRows {
				return event, e
			}
		}
	}
	return event, nil
}
func eventDigest(event Event) string { b, _ := json.Marshal(event); return auditlog.Digest(b) }
func (s *Store) appendAuditTrail(tx *sql.Tx, id int64, kind string) error {
	event, e := readAuditEvent(tx, id, kind != "intent")
	if e != nil {
		return e
	}
	var sequence int64
	previous := auditlog.Zero
	e = tx.QueryRow("SELECT sequence,hash FROM audit_trail ORDER BY sequence DESC LIMIT 1").Scan(&sequence, &previous)
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	record := auditlog.Record{RecordedAt: time.Now().UTC().Format(time.RFC3339Nano), Version: 1, Stream: s.auditClient.Config().Stream, Sequence: sequence + 1, Previous: previous, Kind: kind, Event: event}
	record.Hash = record.Sum()
	if e = record.Validate(record.Stream, sequence+1, previous); e != nil {
		return e
	}
	encoded, e := json.Marshal(record)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT INTO audit_trail VALUES(?,?,?,?)", record.Sequence, id, record.Hash, string(encoded))
	return e
}
func (s *Store) verifyAuditTrailLocked() error {
	if s.auditClient == nil {
		return nil
	}
	rows, e := s.DB.Query("SELECT sequence,audit_id,hash,record FROM audit_trail ORDER BY sequence")
	if e != nil {
		return e
	}
	type expected struct {
		digest string
		key    bool
	}
	latest := map[int64]expected{}
	seq, previous := int64(0), auditlog.Zero
	baseline := baselineHasher()
	var baselineCount, baselineThrough int64
	baselineBlock := true
	for rows.Next() {
		var storedSeq, id int64
		var hash, raw string
		var record auditlog.Record
		if e = rows.Scan(&storedSeq, &id, &hash, &raw); e != nil {
			break
		}
		if json.Unmarshal([]byte(raw), &record) != nil || storedSeq != seq+1 || id != record.Event.ID || hash != record.Hash {
			e = errors.New("audit journal encoding mismatch")
			break
		}
		if e = record.Validate(s.auditClient.Config().Stream, seq+1, previous); e != nil {
			break
		}
		if record.Kind != "baseline" {
			baselineBlock = false
		}
		if record.Kind == "baseline" {
			if !baselineBlock {
				e = errors.New("legacy baseline appeared after witnessed operations")
				break
			}
			if _, exists := latest[id]; exists {
				e = errors.New("duplicate legacy baseline identity")
				break
			}
			addBaseline(baseline, record.Event)
			baselineCount++
			baselineThrough = id
		} else if record.Kind == "intent" {
			baselineBlock = false
			if _, exists := latest[id]; exists || record.Event.Status != "intent" {
				e = errors.New("audit intent identity reused")
				break
			}
		} else if _, exists := latest[id]; !exists {
			e = errors.New("audit completion has no retained intent")
			break
		}
		latest[id] = expected{eventDigest(record.Event), record.Kind != "intent"}
		seq, previous = record.Sequence, record.Hash
	}
	if e == nil {
		e = rows.Err()
	}
	rows.Close()
	if e != nil {
		return e
	}
	var enrollment int
	if e = s.DB.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='audit_enrollment'").Scan(&enrollment); e != nil {
		return e
	}
	if baselineCount > 0 || enrollment > 0 {
		var raw string
		var plan AuditEnrollmentPlan
		if enrollment == 0 {
			return errors.New("unreviewed legacy baseline")
		}
		if e = s.DB.QueryRow("SELECT plan FROM audit_enrollment WHERE id=1").Scan(&raw); e != nil {
			return e
		}
		if json.Unmarshal([]byte(raw), &plan) != nil || !plan.validConfig(s.auditClient.Config()) {
			return errors.New("invalid enrollment provenance")
		}
		if plan.AuditCount != baselineCount || plan.AuditThrough != baselineThrough || plan.BaselineDigest != fmt.Sprintf("%x", baseline.Sum(nil)) {
			return errors.New("legacy baseline differs from reviewed enrollment plan")
		}
	}
	var count int
	if e = s.DB.QueryRow("SELECT COUNT(*) FROM audit").Scan(&count); e != nil {
		return e
	}
	if count != len(latest) {
		return errors.New("audit projection has omitted or extra events")
	}
	for id, wanted := range latest {
		event, e := readAuditEvent(s.DB, id, wanted.key)
		if e != nil || eventDigest(event) != wanted.digest {
			return errors.New("audit projection differs from journal")
		}
	}
	return nil
}
func (s *Store) flushAuditTrailLocked() error {
	if s.auditClient == nil {
		return nil
	}
	var acknowledged, through int64
	if e := s.DB.QueryRow("SELECT acknowledged FROM audit_trail_identity WHERE id=1").Scan(&acknowledged); e != nil {
		return e
	}
	if e := s.DB.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit_trail").Scan(&through); e != nil {
		return e
	}
	remote, e := s.auditClient.Head()
	if e != nil {
		return e
	}
	if remote.Sequence < acknowledged || remote.Sequence > through {
		return errors.New("witness/local history rollback or truncation detected")
	}
	local := auditlog.Zero
	if remote.Sequence > 0 {
		if e = s.DB.QueryRow("SELECT hash FROM audit_trail WHERE sequence=?", remote.Sequence).Scan(&local); e != nil {
			return e
		}
	}
	if local != remote.Head {
		return errors.New("witness/local audit fork detected")
	}
	for sequence := remote.Sequence + 1; sequence <= through; sequence++ {
		var raw string
		var record auditlog.Record
		if e = s.DB.QueryRow("SELECT record FROM audit_trail WHERE sequence=?", sequence).Scan(&raw); e != nil {
			return e
		}
		if json.Unmarshal([]byte(raw), &record) != nil || record.Validate(s.auditClient.Config().Stream, sequence, local) != nil {
			return errors.New("pending audit chain is inconsistent")
		}
		if _, e = s.auditClient.Commit(auditlog.Link{Stream: record.Stream, Sequence: record.Sequence, Previous: record.Previous, Head: record.Hash}); e != nil {
			return e
		}
		local = record.Hash
	}
	_, e = s.DB.Exec("UPDATE audit_trail_identity SET acknowledged=? WHERE id=1", through)
	return e
}
func auditCleanup(function string) bool {
	return function == "C_Finalize" || function == "C_CloseSession" || function == "C_CloseAllSessions" || function == "C_Logout"
}
func (s *Store) witnessedIntent(actor, fn, token string, mechanism uint64) (int64, error) {
	return s.witnessedIntentMode(actor, fn, token, mechanism, false)
}
func (s *Store) witnessedIntentMode(actor, fn, token string, mechanism uint64, deferred bool) (int64, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if deferred {
		if !auditCleanup(fn) {
			return 0, errors.New("only resource cleanup may defer witness acknowledgement")
		}
		if e := s.verifyAuditTrailLocked(); e != nil {
			return 0, e
		}
	} else if e := s.flushAuditTrailLocked(); e != nil {
		return 0, e
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	result, e := tx.Exec("INSERT INTO audit(at,actor,function,token,mechanism,status) VALUES(?,?,?,?,?,'intent')", time.Now().UTC().Format(time.RFC3339Nano), actor, fn, token, mechanism)
	if e != nil {
		return 0, e
	}
	id, e := result.LastInsertId()
	if e != nil {
		return 0, e
	}
	if e = s.appendAuditTrail(tx, id, "intent"); e != nil {
		return 0, e
	}
	if e = tx.Commit(); e != nil {
		return 0, e
	}
	if !deferred {
		if e = s.flushAuditTrailLocked(); e != nil {
			return 0, e
		}
	}
	return id, nil
}
func (s *Store) witnessedCompletion(id int64, status string, rv uint64, reason string, executed *bool) error {
	return s.witnessedCompletionMode(id, status, rv, reason, executed, false)
}
func (s *Store) witnessedCompletionMode(id int64, status string, rv uint64, reason string, executed *bool, deferred bool) error {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if deferred {
		event, e := readAuditEvent(s.DB, id, false)
		if e != nil {
			return e
		}
		if !auditCleanup(event.Function) {
			return errors.New("non-cleanup completion cannot defer witness")
		}
		if reason != "" {
			reason += "; "
		}
		reason += "witness deferred for resource cleanup"
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("UPDATE audit SET status=?,rv=?,reason=?,executed=? WHERE id=?", status, rv, reason, executed, id); e != nil {
		return e
	}
	if e = s.appendAuditTrail(tx, id, "completion"); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	if deferred {
		return nil
	}
	return s.flushAuditTrailLocked()
}
func (s *Store) AuditIntegrity() map[string]any {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if s.auditClient == nil {
		return map[string]any{"profile": "local", "integrity": "unwitnessed"}
	}
	result := map[string]any{"profile": auditlog.Profile, "integrity": "failed", "independent_ownership": "operator_assessed"}
	if e := s.verifyAuditTrailLocked(); e != nil {
		result["error"] = "local audit history verification failed"
		return result
	}
	if e := s.flushAuditTrailLocked(); e != nil {
		result["integrity"] = "unverified"
		result["error"] = "witness unavailable or history differs; inspect independent evidence"
		return result
	}
	var sequence int64
	_ = s.DB.QueryRow("SELECT acknowledged FROM audit_trail_identity WHERE id=1").Scan(&sequence)
	result["integrity"] = "verified"
	var enrolled int
	if e := s.DB.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='audit_enrollment'").Scan(&enrolled); e == nil && enrolled != 0 {
		var raw string
		var plan AuditEnrollmentPlan
		if s.DB.QueryRow("SELECT plan FROM audit_enrollment WHERE id=1").Scan(&raw) == nil && json.Unmarshal([]byte(raw), &plan) == nil {
			result["legacy_baseline_records"] = plan.AuditCount
			result["historical_execution_assurance"] = "legacy baseline not witnessed at original execution"
		}
	}
	result["through_sequence"] = sequence
	return result
}
func (s *Store) auditExportBoundary() (int64, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if s.auditClient == nil {
		return 0, errors.New("witnessed audit is not enabled")
	}
	if e := s.verifyAuditTrailLocked(); e != nil {
		return 0, e
	}
	var through int64
	e := s.DB.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit_trail").Scan(&through)
	return through, e
}
func (s *Store) writeAuditSnapshot(writer io.Writer, through int64, authorized func() bool) error {
	var cursor int64
	for cursor < through {
		rows, e := s.DB.Query("SELECT sequence,record FROM audit_trail WHERE sequence>? AND sequence<=? ORDER BY sequence LIMIT 128", cursor, through)
		if e != nil {
			return e
		}
		type line struct {
			sequence int64
			record   string
		}
		page := []line{}
		for rows.Next() {
			var value line
			if e = rows.Scan(&value.sequence, &value.record); e != nil {
				break
			}
			page = append(page, value)
		}
		if e == nil {
			e = rows.Err()
		}
		rows.Close()
		if e != nil {
			return e
		}
		if len(page) == 0 {
			return errors.New("audit export snapshot was truncated")
		}
		if authorized != nil && !authorized() {
			return errors.New("audit export authority lost")
		}
		for _, value := range page {
			if value.sequence != cursor+1 {
				return errors.New("audit export snapshot has a gap")
			}
			if _, e = fmt.Fprintln(writer, value.record); e != nil {
				return e
			}
			cursor = value.sequence
		}
	}
	return nil
}
func (s *Store) ExportAuditTrail(writer io.Writer) error {
	through, e := s.auditExportBoundary()
	if e != nil {
		return e
	}
	return s.writeAuditSnapshot(writer, through, nil)
}

func (s *Store) AuditProfile() string {
	if s.auditClient != nil {
		return auditlog.Profile
	}
	return "local"
}
