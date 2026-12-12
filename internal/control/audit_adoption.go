package control

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"strings"
	"time"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
)

const auditEnrollmentSchema = `CREATE TABLE audit_enrollment(id INTEGER PRIMARY KEY CHECK(id=1),plan TEXT NOT NULL);`

type AuditEnrollmentPlan struct {
	Version        int      `json:"version"`
	Stream         string   `json:"stream"`
	PublicKey      string   `json:"public_key"`
	AuditThrough   int64    `json:"audit_through"`
	AuditCount     int64    `json:"audit_count"`
	BaselineDigest string   `json:"baseline_digest"`
	Partition      string   `json:"partition,omitempty"`
	PartitionUID   string   `json:"partition_uid,omitempty"`
	Applications   []string `json:"applications,omitempty"`
	KeyPolicy      string   `json:"key_policy,omitempty"`
}
type AuditEnrollmentReceipt struct {
	Profile                      string              `json:"profile"`
	LegacyBaseline               AuditEnrollmentPlan `json:"legacy_baseline"`
	Integrity                    string              `json:"integrity"`
	HistoricalExecutionAssurance string              `json:"historical_execution_assurance"`
}

func baselineHasher() hash.Hash {
	h := sha256.New()
	h.Write([]byte("hsm-legacy-audit-baseline-v1\n"))
	return h
}
func addBaseline(h hash.Hash, event Event) {
	b, _ := json.Marshal(event)
	h.Write(b)
	h.Write([]byte{'\n'})
}
func unpartitionedAdoption(db *sql.DB) error {
	_, _, _, e := witnessedPartitionScope(db)
	return e
}
func CheckAuditJournalOutput(dir, output string) error {
	if e := validRecoveryOutput(dir, output); e != nil {
		return e
	}
	return privatefile.Available(output)
}
func baselinePlan(db *sql.DB, config *auditlog.Config) (AuditEnrollmentPlan, error) {
	p := AuditEnrollmentPlan{Version: 1, Stream: config.Stream, PublicKey: config.PublicKey}
	name, uid, apps, e := witnessedPartitionScope(db)
	if e != nil {
		return p, e
	}
	if name != "" {
		p.Version = 2
		p.Partition = name
		p.PartitionUID = uid
		p.Applications = apps
		p.KeyPolicy = p2ModeFromDB(db)
		if p.KeyPolicy != "" {
			p.Version = 3
		}
	}
	h := baselineHasher()
	var cursor int64
	for {
		rows, e := db.Query("SELECT id FROM audit WHERE id>? ORDER BY id LIMIT 512", cursor)
		if e != nil {
			return p, e
		}
		ids := []int64{}
		for rows.Next() {
			var id int64
			if e = rows.Scan(&id); e != nil {
				break
			}
			ids = append(ids, id)
		}
		if e == nil {
			e = rows.Err()
		}
		rows.Close()
		if e != nil {
			return p, e
		}
		if len(ids) == 0 {
			break
		}
		for _, id := range ids {
			event, e := readAuditEvent(db, id, true)
			if e != nil {
				return p, e
			}
			addBaseline(h, event)
			p.AuditCount++
			p.AuditThrough = id
			cursor = id
		}
	}
	p.BaselineDigest = hex.EncodeToString(h.Sum(nil))
	return p, nil
}
func sameEnrollment(a, b AuditEnrollmentPlan) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
func (p AuditEnrollmentPlan) validConfig(config auditlog.Config) bool { return p.valid(&config) }
func (p AuditEnrollmentPlan) valid(config *auditlog.Config) bool {
	scopeValid := p.Version == 1 && p.Partition == "" && p.PartitionUID == "" && len(p.Applications) == 0 && p.KeyPolicy == "" || p.Version == 2 && identifier.MatchString(p.Partition) && digestString(p.PartitionUID) && validPlatformApplications(p.Applications) && p.KeyPolicy == "" || p.Version == 3 && identifier.MatchString(p.Partition) && digestString(p.PartitionUID) && validPlatformApplications(p.Applications) && p.KeyPolicy == keyPolicyMode
	return scopeValid && p.Stream == config.Stream && p.PublicKey == config.PublicKey && auditlog.ValidStream(p.Stream) && auditlog.ValidDigest(p.BaselineDigest) && p.AuditCount >= 0 && p.AuditThrough >= 0
}
func InspectAuditEnrollment(dir string, config *auditlog.Config) (AuditEnrollmentPlan, error) {
	var empty AuditEnrollmentPlan
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "?\r\n") {
		return empty, errors.New("absolute existing data directory required")
	}
	if config == nil {
		return empty, errors.New("explicit original witness configuration required")
	}
	if _, e := regularFileExists(filepath.Join(dir, "management.sqlite")); e != nil {
		return empty, e
	}
	lock, e := LockData(dir)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	db, e := sqliteRead(filepath.Join(dir, "management.sqlite"), false)
	if e != nil {
		return empty, e
	}
	defer db.Close()
	if e = unpartitionedAdoption(db); e != nil {
		return empty, e
	}
	name, _, _, e := witnessedPartitionScope(db)
	if e != nil {
		return empty, e
	}
	if name != "" {
		if _, e = checkPlatformDB(filepath.Join(dir, "management.sqlite"), true, false); e != nil {
			return empty, e
		}
	}
	var enrolled int
	if e = db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='audit_trail_identity'").Scan(&enrolled); e != nil {
		return empty, e
	}
	if enrolled != 0 {
		return empty, errors.New("store is already witness-bound; resume using its original saved enrollment plan")
	}
	client, e := auditlog.NewClient(*config)
	if e != nil {
		return empty, e
	}
	head, e := client.Head()
	if e != nil {
		return empty, e
	}
	if head.Sequence != 0 {
		return empty, errors.New("enrollment requires a fresh witness stream")
	}
	return baselinePlan(db, config)
}
func regularFileExists(path string) (bool, error) {
	f, e := regularFile(path)
	if e != nil {
		return false, e
	}
	f.Close()
	return true, nil
}
func EnrollAudit(dir string, config *auditlog.Config, plan AuditEnrollmentPlan) (AuditEnrollmentReceipt, error) {
	receipt := AuditEnrollmentReceipt{Profile: auditlog.Profile, LegacyBaseline: plan, Integrity: "pending", HistoricalExecutionAssurance: "legacy baseline was not witnessed at execution time"}
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "?\r\n") {
		return receipt, errors.New("absolute existing data directory required")
	}
	if _, e := os.Lstat(filepath.Join(dir, auditRecoveryPending)); !os.IsNotExist(e) {
		return receipt, errors.New("pending recovery must use explicit recovery resumption")
	}
	if config == nil || !plan.valid(config) {
		return receipt, errors.New("valid reviewed enrollment plan and matching witness configuration required")
	}
	if _, e := regularFileExists(filepath.Join(dir, "management.sqlite")); e != nil {
		return receipt, e
	}
	lock, e := LockData(dir)
	if e != nil {
		return receipt, e
	}
	defer lock.Close()
	s, e := openStore(dir, nil, true)
	if e != nil {
		return receipt, e
	}
	defer s.DB.Close()
	if e = unpartitionedAdoption(s.DB); e != nil {
		return receipt, e
	}
	name, uid, apps, e := witnessedPartitionScope(s.DB)
	if e != nil || name != plan.Partition || uid != plan.PartitionUID || strings.Join(apps, ",") != strings.Join(plan.Applications, ",") || p2ModeFromDB(s.DB) != plan.KeyPolicy {
		return receipt, errors.New("reviewed partition scope changed; retain original plan and binding")
	}
	if name != "" {
		if _, e = checkPlatformDB(filepath.Join(dir, "management.sqlite"), true, false); e != nil {
			return receipt, e
		}
	}

	client, e := auditlog.NewClient(*config)
	if e != nil {
		return receipt, e
	}
	var enrolled int
	if e = s.DB.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='audit_trail_identity'").Scan(&enrolled); e != nil {
		return receipt, e
	}
	if enrolled == 0 {
		actual, e := baselinePlan(s.DB, config)
		if e != nil {
			return receipt, e
		}
		if !sameEnrollment(plan, actual) {
			return receipt, errors.New("legacy audit changed after inspection; review a new enrollment plan")
		}
		head, e := client.Head()
		if e != nil {
			return receipt, e
		}
		if head.Sequence != 0 || head.Head != auditlog.Zero {
			return receipt, errors.New("witness stream is not fresh; retain original state")
		}
		tx, e := s.DB.Begin()
		if e != nil {
			return receipt, e
		}
		defer tx.Rollback()
		if _, e = tx.Exec(auditTrailSchema + auditEnrollmentSchema); e != nil {
			return receipt, e
		}
		encoded, _ := json.Marshal(plan)
		if _, e = tx.Exec("INSERT INTO audit_enrollment VALUES(1,?)", string(encoded)); e != nil {
			return receipt, e
		}
		if _, e = tx.Exec("INSERT INTO audit_trail_identity VALUES(1,?,?,?,0)", auditlog.Profile, config.Stream, config.PublicKey); e != nil {
			return receipt, e
		}
		sequence, previous, recorded := int64(0), auditlog.Zero, time.Now().UTC().Format(time.RFC3339Nano)
		var cursor int64
		for {
			rows, e := tx.Query("SELECT id FROM audit WHERE id>? ORDER BY id LIMIT 512", cursor)
			if e != nil {
				return receipt, e
			}
			ids := []int64{}
			for rows.Next() {
				var id int64
				if e = rows.Scan(&id); e != nil {
					break
				}
				ids = append(ids, id)
			}
			if e == nil {
				e = rows.Err()
			}
			rows.Close()
			if e != nil {
				return receipt, e
			}
			if len(ids) == 0 {
				break
			}
			for _, id := range ids {
				event, e := readAuditEvent(tx, id, true)
				if e != nil {
					return receipt, e
				}
				sequence++
				record := auditlog.Record{Version: 1, Stream: config.Stream, Sequence: sequence, Previous: previous, RecordedAt: recorded, Kind: "baseline", Event: event}
				record.Hash = record.Sum()
				if e = record.Validate(config.Stream, sequence, previous); e != nil {
					return receipt, e
				}
				raw, _ := json.Marshal(record)
				if _, e = tx.Exec("INSERT INTO audit_trail VALUES(?,?,?,?)", sequence, id, record.Hash, string(raw)); e != nil {
					return receipt, e
				}
				previous = record.Hash
				cursor = id
			}
		}
		if e = tx.Commit(); e != nil {
			return receipt, e
		}
	} else {
		var encoded string
		var saved AuditEnrollmentPlan
		if e = s.DB.QueryRow("SELECT plan FROM audit_enrollment WHERE id=1").Scan(&encoded); e != nil || json.Unmarshal([]byte(encoded), &saved) != nil || !sameEnrollment(saved, plan) {
			return receipt, errors.New("original enrollment plan required; binding cannot be replaced")
		}
	}
	if e = s.initAuditTrail(config); e != nil {
		return receipt, fmt.Errorf("enrollment binding retained; resume with original plan and witness: %w", e)
	}
	if e = ensureWitnessedPartitionBinding(s); e != nil {
		return receipt, e
	}
	function := "platform:audit-enroll:" + plan.BaselineDigest[:24]
	var id int64
	var status, reason string
	e = s.DB.QueryRow("SELECT id,status,reason FROM audit WHERE function=? ORDER BY id DESC LIMIT 1", function).Scan(&id, &status, &reason)
	if e == sql.ErrNoRows {
		id, e = s.Intent("trusted-host-operator", function, "", 0)
	}
	if e != nil {
		return receipt, e
	}
	message := "legacy baseline " + plan.BaselineDigest + " was not witnessed at execution time"
	if status != "completed" || reason != message {
		if e = s.Complete(id, "completed", 200, message); e != nil {
			return receipt, e
		}
	}
	if e = s.verifyAuditTrailLocked(); e != nil {
		return receipt, e
	}
	if e = s.flushAuditTrailLocked(); e != nil {
		return receipt, e
	}
	receipt.Integrity = "verified"
	return receipt, nil
}

// ExportOfflineAudit locks the source and saves a complete metadata-only journal.
func ExportOfflineAudit(dir, output string, config *auditlog.Config) error {
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "?\r\n") {
		return errors.New("absolute existing source directory required")
	}
	if e := validRecoveryOutput(dir, output); e != nil {
		return e
	}
	if config == nil {
		return errors.New("original witness configuration required")
	}
	if _, e := regularFileExists(filepath.Join(dir, "management.sqlite")); e != nil {
		return e
	}
	if e := privatefile.Available(output); e != nil {
		return e
	}
	lock, e := LockData(dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	s, e := OpenWithAudit(dir, config)
	if e != nil {
		return e
	}
	defer s.DB.Close()
	file, e := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	ok := false
	defer func() {
		file.Close()
		if !ok {
			os.Remove(output)
		}
	}()
	if e = s.ExportAuditTrail(file); e != nil {
		return e
	}
	if e = file.Sync(); e != nil {
		return e
	}
	if e = file.Close(); e != nil {
		return e
	}
	if e = syncDirectory(filepath.Dir(output)); e != nil {
		return e
	}
	ok = true
	return nil
}
