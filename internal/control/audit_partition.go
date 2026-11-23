package control

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"example.com/soft-hsm/internal/auditlog"
)

// One witnessed stream covers one immutable P1 realm. P2 is deliberately not
// admitted by these helpers, including an enabled but empty logical-key schema.
func witnessedPartitionScope(db *sql.DB) (name, uid string, apps []string, err error) {
	var logical, partition int
	if err = db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('logical_keys','key_sign_grants','key_operation_audit')").Scan(&logical); err != nil {
		return
	}
	if logical != 0 || p2ModeFromDB(db) != "" {
		err = errors.New("combined P2 witnessed enrollment/recovery remains unqualified")
		return
	}
	if err = db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='application_grants'").Scan(&partition); err != nil {
		return
	}
	name, uid, err = partitionSettings(db)
	if err != nil {
		return
	}
	if (name != "") != (partition == 1) {
		err = errors.New("partition schema and binding differ")
		return
	}
	if name != "" {
		var raw string
		if err = db.QueryRow("SELECT value FROM settings WHERE name='partition_applications'").Scan(&raw); err != nil {
			return
		}
		if json.Unmarshal([]byte(raw), &apps) != nil || !validPlatformApplications(apps) {
			err = errors.New("valid bound partition applications required")
		}
	}
	return
}
func partitionBindingMessage(name, uid string, apps []string) string {
	raw, _ := json.Marshal(apps)
	return "P1 partition " + name + " uid " + uid + " applications sha256 " + auditlog.Digest(raw)
}
func verifyPartitionBinding(db *sql.DB, m PlatformManifest) error {
	name, uid, apps, e := witnessedPartitionScope(db)
	if e != nil {
		return e
	}
	if name != m.Partition || uid != m.PartitionUID || strings.Join(apps, ",") != strings.Join(m.Applications, ",") || m.KeyPolicy != "" {
		return errors.New("partition/key-policy manifest differs from database")
	}
	if name == "" {
		return nil
	}
	var status, reason string
	var id int64
	var rv uint64
	if e = db.QueryRow("SELECT id,status,rv,reason FROM audit WHERE function=? ORDER BY id DESC LIMIT 1", "platform:partition-bind:"+uid).Scan(&id, &status, &rv, &reason); e != nil || status != "completed" || rv != 200 || reason != partitionBindingMessage(name, uid, apps) || !partitionBindingWasWitnessed(db, id) {
		return errors.New("matching witnessed partition binding required")
	}
	return nil
}
func partitionBindingWasWitnessed(db *sql.DB, id int64) bool {
	var raw string
	if db.QueryRow("SELECT record FROM audit_trail WHERE audit_id=? ORDER BY sequence DESC LIMIT 1", id).Scan(&raw) != nil {
		return false
	}
	var record auditlog.Record
	return auditlog.Decode(strings.NewReader(raw), &record) == nil && record.Kind == "completion"
}
func ensureWitnessedPartitionBinding(s *Store) error {
	name, uid, apps, e := witnessedPartitionScope(s.DB)
	if e != nil || name == "" {
		return e
	}
	function := "platform:partition-bind:" + uid
	message := partitionBindingMessage(name, uid, apps)
	var id int64
	var status, reason string
	e = s.DB.QueryRow("SELECT id,status,reason FROM audit WHERE function=? ORDER BY id DESC LIMIT 1", function).Scan(&id, &status, &reason)
	if e == sql.ErrNoRows {
		id, e = s.Intent("trusted-host-operator", function, "", 0)
	}
	if e != nil {
		return e
	}
	if status == "completed" {
		if partitionBindingWasWitnessed(s.DB, id) {
			if reason != message {
				return errors.New("witnessed partition scope changed")
			}
			return nil
		}
		// A historical baseline record cannot stand in for a newly witnessed
		// realm binding, even when its function and text happen to match.
		id, e = s.Intent("trusted-host-operator", function, "", 0)
		if e != nil {
			return e
		}
	}
	return s.Complete(id, "completed", 200, message)
}
func verifyRestorePartition(m PlatformManifest, name, uid string, required bool) error {
	if required && m.Partition != "" && (name == "" || uid == "") {
		return errors.New("explicit original partition ID and UID required for witnessed P1 recovery")
	}
	if name != "" || uid != "" {
		if name != m.Partition || uid != m.PartitionUID {
			return errors.New("recovery partition confirmation differs from authenticated snapshot")
		}
	}
	return nil
}
func sameApplications(a, b []string) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
