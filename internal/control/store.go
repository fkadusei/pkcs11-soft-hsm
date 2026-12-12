package control

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
	_ "github.com/mattn/go-sqlite3"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Policy struct {
	PINLimit         int      `json:"pin_limit"`
	AllowExtractable bool     `json:"allow_extractable"`
	AllowImport      bool     `json:"allow_import"`
	Mechanisms       []uint64 `json:"mechanisms"`
}
type Faults struct {
	LatencyMS        int  `json:"latency_ms"`
	Unavailable      bool `json:"unavailable"`
	SessionLimit     int  `json:"session_limit"`
	AuditUnavailable bool `json:"audit_unavailable"`
}
type Principal struct {
	Name       string `json:"name"`
	Role       string `json:"role"`
	hash       string
	generation int64
}
type Event = auditlog.Event
type Store struct {
	auditMu        sync.Mutex
	auditClient    *auditlog.Client
	DB             *sql.DB
	Dir            string
	mu             sync.Mutex
	loginMu        sync.Mutex
	Policy         Policy
	Faults         Faults
	active         int
	pendingOpen    int
	quiesced       bool
	sessions       map[int]map[uint64]string
	sessionBirth   map[int]uint64
	partition      *PartitionRuntime
	keyPolicy      bool
	stateful       bool
	statefulGrants map[string]Call
}

func DefaultPolicy() Policy {
	return Policy{PINLimit: 5, Mechanisms: []uint64{0, 1, 9, 13, 0x0f, 0x17, 0x1c, 0x1d, 0x40, 0x41, 0x43, 0x44, 0x250, 0x251, 0x260, 0x261, 0x350, 0x1040, 0x1041, 0x1044, 0x1045, 0x1050, 0x1080, 0x1087, 0x2109, 0x210a}}
}
func Open(dir string) (*Store, error) { return OpenWithAudit(dir, nil) }
func OpenWithAudit(dir string, config *auditlog.Config) (*Store, error) {
	if _, e := os.Lstat(filepath.Join(dir, auditRecoveryPending)); !os.IsNotExist(e) {
		return nil, errors.New("witnessed platform recovery is pending; use explicit recovery resumption before starting the service")
	}
	return openStore(dir, config, false)
}

// skipAudit is only for exclusively locked offline enrollment and authenticated private recovery staging.
func openStore(dir string, config *auditlog.Config, skipAudit bool) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", filepath.Join(dir, "management.sqlite")+"?_busy_timeout=5000&_journal_mode=WAL&_synchronous=FULL&_foreign_keys=on")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	schema := `CREATE TABLE IF NOT EXISTS identities(name TEXT PRIMARY KEY,role TEXT NOT NULL,hash TEXT UNIQUE NOT NULL);
 CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY,value TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS lockouts(token TEXT NOT NULL,user_type INTEGER NOT NULL,failures INTEGER NOT NULL,PRIMARY KEY(token,user_type));
 CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL,actor TEXT NOT NULL,function TEXT NOT NULL,token TEXT NOT NULL,mechanism INTEGER NOT NULL,status TEXT NOT NULL,rv INTEGER NOT NULL DEFAULT 0,reason TEXT NOT NULL DEFAULT '',executed INTEGER CHECK(executed IN (0,1) OR executed IS NULL));
 CREATE TABLE IF NOT EXISTS cookies(hash TEXT PRIMARY KEY,name TEXT NOT NULL REFERENCES identities(name),expires INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS progress(name TEXT NOT NULL,lab TEXT NOT NULL,PRIMARY KEY(name,lab));`
	if _, err = db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	// Additive migration: historical calls stay NULL, never fabricated as execution.
	columns, e := db.Query("PRAGMA table_info(audit)")
	if e != nil {
		db.Close()
		return nil, e
	}
	hasExecution := false
	for columns.Next() {
		var cid, notnull, pk int
		var name, kind string
		var defaultValue any
		if e = columns.Scan(&cid, &name, &kind, &notnull, &defaultValue, &pk); e != nil {
			columns.Close()
			db.Close()
			return nil, e
		}
		hasExecution = hasExecution || name == "executed"
	}
	e = columns.Err()
	columns.Close()
	if e != nil {
		db.Close()
		return nil, e
	}
	if !hasExecution {
		if _, e = db.Exec("ALTER TABLE audit ADD COLUMN executed INTEGER CHECK(executed IN (0,1) OR executed IS NULL)"); e != nil {
			db.Close()
			return nil, e
		}
	}
	s := &Store{DB: db, Dir: dir, Policy: DefaultPolicy(), sessions: map[int]map[uint64]string{}}
	for name, dest := range map[string]any{"policy": &s.Policy, "faults": &s.Faults} {
		var raw string
		err = db.QueryRow("SELECT value FROM settings WHERE name=?", name).Scan(&raw)
		if err == nil {
			if err = json.Unmarshal([]byte(raw), dest); err != nil {
				db.Close()
				return nil, err
			}
		} else if err != sql.ErrNoRows {
			db.Close()
			return nil, err
		}
	}
	if err = s.migrateCredentials(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateReminders(); err != nil {
		db.Close()
		return nil, err
	}
	if skipAudit {
		return s, nil
	}
	if config != nil && p2ModeFromDB(db) != "" {
		var raw string
		var plan AuditEnrollmentPlan
		err = db.QueryRow("SELECT plan FROM audit_enrollment WHERE id=1").Scan(&raw)
		if err != nil || json.Unmarshal([]byte(raw), &plan) != nil || plan.Version != 3 || plan.KeyPolicy != keyPolicyMode || !plan.valid(config) {
			db.Close()
			return nil, errors.New("witnessed P2 requires its reviewed original enrollment plan")
		}
	}
	// Enrolled stores cannot fall back to local-only auditing.
	if err = s.initAuditTrail(config); err != nil {
		db.Close()
		return nil, err
	}
	// Preserve interrupted outcomes through the same immutable journal.
	if s.auditClient == nil {
		if _, err = db.Exec("UPDATE audit SET status='unresolved',reason='service restarted before completion' WHERE status='intent'"); err != nil {
			db.Close()
			return nil, err
		}
	} else {
		rows, e := db.Query("SELECT id FROM audit WHERE status='intent'")
		if e != nil {
			db.Close()
			return nil, e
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
			db.Close()
			return nil, e
		}
		for _, id := range ids {
			if e = s.Complete(id, "unresolved", 0, "service restarted before completion"); e != nil {
				db.Close()
				return nil, e
			}
		}
	}
	return s, nil
}
func RandomSecret() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}
func Hash(secret string) string { h := sha256.Sum256([]byte(secret)); return hex.EncodeToString(h[:]) }
func (s *Store) Bootstrap() error {
	var count int
	if err := s.DB.QueryRow("SELECT count(*) FROM identities").Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	path := filepath.Join(s.Dir, "bootstrap-admin.key")
	var secret string
	saved, err := privatefile.Read(path)
	if err == nil {
		// Resume an interrupted first bootstrap without replacing the saved secret.
		secret = strings.TrimSpace(string(saved))
		if len(secret) != 64 {
			return errors.New("invalid existing bootstrap file")
		}
		if _, err = hex.DecodeString(secret); err != nil {
			return errors.New("invalid existing bootstrap file")
		}
	} else if os.IsNotExist(err) {
		secret, err = RandomSecret()
		if err != nil {
			return err
		}
		if err = privatefile.Write(path, []byte(secret+"\n")); err != nil {
			return err
		}
	} else {
		return err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if _, err = tx.Exec("INSERT INTO identities(name,role,hash) VALUES('admin','administrator',?)", Hash(secret)); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO identity_lifecycle(name,generation,created_at,activated_at,expires_at,bootstrap) VALUES('admin',1,?,?,?,1)", now, now, now+24*60*60); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) Authenticate(secret string) (Principal, error) {
	var p Principal
	err := s.DB.QueryRow(`SELECT i.name,i.role,i.hash,COALESCE(l.generation,1) FROM identities i LEFT JOIN identity_lifecycle l ON l.name=i.name WHERE i.hash=? AND (l.name IS NULL OR (l.activated_at IS NOT NULL AND l.revoked_at IS NULL AND (l.expires_at IS NULL OR l.expires_at>?)))`, Hash(secret), time.Now().Unix()).Scan(&p.Name, &p.Role, &p.hash, &p.generation)
	return p, err
}
func (s *Store) Cookie(secret string) (Principal, error) {
	var p Principal
	err := s.DB.QueryRow(`SELECT i.name,i.role,i.hash,COALESCE(l.generation,1) FROM cookies c JOIN identities i ON i.name=c.name LEFT JOIN identity_lifecycle l ON l.name=i.name LEFT JOIN cookie_generations g ON g.hash=c.hash WHERE c.hash=? AND c.expires>? AND COALESCE(g.generation,1)=COALESCE(l.generation,1) AND (l.name IS NULL OR (l.activated_at IS NOT NULL AND l.revoked_at IS NULL AND (l.expires_at IS NULL OR l.expires_at>?)))`, Hash(secret), time.Now().Unix(), time.Now().Unix()).Scan(&p.Name, &p.Role, &p.hash, &p.generation)
	return p, err
}
func (s *Store) SaveSetting(name string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec("INSERT INTO settings(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", name, string(b))
	return err
}
func (s *Store) Intent(actor, fn, token string, mech uint64) (int64, error) {
	if mech == ^uint64(0) || mech == 9007199254740991 {
		mech = 0
	}
	if s.auditClient != nil {
		return s.witnessedIntent(actor, fn, token, mech)
	}
	res, err := s.DB.Exec("INSERT INTO audit(at,actor,function,token,mechanism,status) VALUES(?,?,?,?,?,'intent')", time.Now().UTC().Format(time.RFC3339Nano), actor, fn, token, mech)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}
func (s *Store) Complete(id int64, status string, rv uint64, reason string) error {
	return s.CompleteExecution(id, status, rv, reason, nil)
}
func (s *Store) CompleteExecution(id int64, status string, rv uint64, reason string, executed *bool) error {
	if s.auditClient != nil {
		return s.witnessedCompletion(id, status, rv, reason, executed)
	}
	_, err := s.DB.Exec("UPDATE audit SET status=?,rv=?,reason=?,executed=? WHERE id=?", status, rv, reason, executed, id)
	return err
}
func ValidatePolicy(p Policy) error {
	if p.PINLimit < 1 || p.PINLimit > 20 || len(p.Mechanisms) == 0 || len(p.Mechanisms) > 128 {
		return errors.New("pin_limit must be 1..20 and mechanisms must be a nonempty supported subset")
	}
	allowed := map[uint64]bool{}
	for _, m := range DefaultPolicy().Mechanisms {
		allowed[m] = true
	}
	// Known opt-in mechanisms are valid policy entries without being enabled
	// by default. Availability still requires the witnessed backend profile.
	for _, m := range []uint64{0x4032, 0x4033, 0x4034, 0x4036} {
		allowed[m] = true
	}
	seen := map[uint64]bool{}
	for _, m := range p.Mechanisms {
		if !allowed[m] || seen[m] {
			return errors.New("unsupported or duplicate mechanism")
		}
		seen[m] = true
	}
	return nil
}
func (s *Store) Events(limit int) ([]Event, error) {
	rows, err := s.DB.Query("SELECT id,at,actor,function,token,mechanism,status,rv,reason,executed FROM audit ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []Event{}
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.ID, &e.At, &e.Actor, &e.Function, &e.Token, &e.Mechanism, &e.Status, &e.RV, &e.Reason, &e.Executed); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}
