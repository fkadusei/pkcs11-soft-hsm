package auditretention

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"example.com/soft-hsm/internal/auditlog"
	"fmt"
	_ "github.com/mattn/go-sqlite3"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const schema = `CREATE TABLE IF NOT EXISTS binding(id INTEGER PRIMARY KEY CHECK(id=1),stream TEXT NOT NULL,pin TEXT NOT NULL,checkpoint TEXT NOT NULL);CREATE TABLE IF NOT EXISTS records(sequence INTEGER PRIMARY KEY,record TEXT NOT NULL);CREATE TABLE IF NOT EXISTS health(id INTEGER PRIMARY KEY CHECK(id=1),record TEXT NOT NULL);`

type Collector struct {
	db          *sql.DB
	lock        *os.File
	directory   string
	stream, pin string
}

func privateDir(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("absolute private retention directory required")
	}
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		info, e := os.Lstat(p)
		if e == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
			return errors.New("retention directory cannot traverse links")
		}
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	if e := os.MkdirAll(path, 0700); e != nil {
		return e
	}
	info, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("retention directory must be private (chmod 700)")
	}
	return nil
}
func openDB(directory string, readonly bool) (*sql.DB, error) {
	path := filepath.Join(directory, "journal.sqlite")
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private regular retention database required")
	}
	mode := "rw"
	if readonly {
		mode = "ro"
	}
	uri := url.URL{Scheme: "file", Path: path}
	db, e := sql.Open("sqlite3", uri.String()+"?mode="+mode+"&_busy_timeout=3000&_synchronous=FULL&_journal_mode=DELETE")
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	if e = db.Ping(); e != nil {
		db.Close()
		return nil, e
	}
	return db, nil
}
func Open(directory string, cfg Config) (*Collector, error) {
	// Resolve platform-owned parent links (for example macOS /var) once, while
	// refusing a custody-directory symlink or a database symlink.
	if !filepath.IsAbs(directory) {
		return nil, errors.New("absolute custody directory required")
	}
	if info, err := os.Lstat(directory); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("custody directory cannot be a link")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, err
	}
	directory = canonical

	cfg, e := cfg.normalized()
	if e != nil {
		return nil, e
	}
	wc, e := auditlog.ReadConfig(cfg.WitnessConfig)
	if e != nil {
		return nil, e
	}
	client, e := auditlog.NewClient(*wc)
	if e != nil {
		return nil, e
	}
	if e = privateDir(directory); e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(directory)
	if e != nil {
		return nil, e
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "collector.lock", "journal.sqlite", "journal.sqlite-journal":
		default:
			return nil, errors.New("use a dedicated custody directory without source data, credentials or exports")
		}
	}

	lock, e := os.OpenFile(filepath.Join(directory, "collector.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		lock.Close()
		return nil, errors.New("retention writer already active")
	}
	ok := false
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	path := filepath.Join(directory, "journal.sqlite")
	created := false
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err == nil {
		f.Close()
		created = true
	} else if !os.IsExist(err) {
		return nil, err
	}
	db, e := openDB(directory, false)
	if e != nil {
		return nil, e
	}
	defer func() {
		if !ok {
			db.Close()
		}
	}()
	if _, e = db.Exec(schema); e != nil {
		return nil, e
	}
	c := &Collector{db: db, lock: lock, directory: directory, stream: wc.Stream, pin: wc.PublicKey}
	zero, _ := json.Marshal(auditlog.Checkpoint{Version: 1, Stream: wc.Stream, Head: auditlog.Zero})
	if created {
		if _, e = db.Exec("INSERT INTO binding VALUES(1,?,?,?)", wc.Stream, wc.PublicKey, string(zero)); e != nil {
			return nil, e
		}
	}
	if _, e = c.verify(client); e != nil {
		return nil, e
	}
	parent, e := os.Open(directory)
	if e != nil {
		return nil, e
	}
	e = parent.Sync()
	parent.Close()
	if e != nil {
		return nil, e
	}
	ok = true
	return c, nil
}
func (c *Collector) Close() error { e := c.db.Close(); c.lock.Close(); return e }

type queryer interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

func verify(db queryer, client *auditlog.Client) (auditlog.Checkpoint, error) {
	var cp auditlog.Checkpoint
	var stream, pin, raw string
	if e := db.QueryRow("SELECT stream,pin,checkpoint FROM binding WHERE id=1").Scan(&stream, &pin, &raw); e != nil {
		return cp, e
	}
	cfg := client.Config()
	if stream != cfg.Stream || pin != cfg.PublicKey || auditlog.Decode(bytes.NewReader([]byte(raw)), &cp) != nil {
		return cp, errors.New("retention witness binding differs")
	}
	if cp.Nonce != "" {
		if e := client.VerifyRetained(cp); e != nil {
			return cp, e
		}
	} else if cp.Sequence != 0 || cp.Head != auditlog.Zero || cp.Stream != stream {
		return cp, errors.New("invalid initial retention boundary")
	}
	rows, e := db.Query("SELECT sequence,record FROM records ORDER BY sequence")
	if e != nil {
		return cp, e
	}
	defer rows.Close()
	var seq int64
	head := auditlog.Zero
	for rows.Next() {
		var sequence int64
		var record auditlog.Record
		var line string
		if e = rows.Scan(&sequence, &line); e != nil {
			return cp, e
		}
		if sequence != seq+1 || len(line) > 16384 || auditlog.Decode(bytes.NewReader([]byte(line)), &record) != nil || record.Validate(stream, seq+1, head) != nil {
			return cp, errors.New("retained journal integrity failure")
		}
		seq, head = sequence, record.Hash
	}
	if e = rows.Err(); e != nil {
		return cp, e
	}
	if seq != cp.Sequence || head != cp.Head {
		return cp, errors.New("retained journal/checkpoint mismatch")
	}
	return cp, nil
}
func (c *Collector) verify(client *auditlog.Client) (auditlog.Checkpoint, error) {
	return verify(c.db, client)
}
func Export(directory, configFile, output string) error {
	if !filepath.IsAbs(directory) || !filepath.IsAbs(output) {
		return errors.New("absolute custody and export paths required")
	}
	relative, e := filepath.Rel(directory, output)
	if e != nil || relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return errors.New("save recovery export outside the dedicated custody directory")
	}

	cfg, e := ReadConfig(configFile)
	if e != nil {
		return e
	}
	wc, e := auditlog.ReadConfig(cfg.WitnessConfig)
	if e != nil {
		return e
	}
	client, e := auditlog.NewClient(*wc)
	if e != nil {
		return e
	}
	db, e := openDB(directory, true)
	if e != nil {
		return e
	}
	defer db.Close()
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	cp, e := verify(tx, client)
	if e != nil {
		return e
	}
	head, e := client.Head()
	if e != nil {
		return e
	}
	if cp.Sequence != head.Sequence || cp.Head != head.Head {
		return errors.New("retention is behind fresh witness; preserve custody and investigate missing tail")
	}
	file, e := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return errors.New("new private journal output required")
	}
	ok := false
	defer func() {
		file.Close()
		if !ok {
			os.Remove(output)
		}
	}()
	rows, e := tx.Query("SELECT record FROM records ORDER BY sequence")
	if e != nil {
		return e
	}
	for rows.Next() {
		var raw string
		if e = rows.Scan(&raw); e != nil {
			break
		}
		_, e = fmt.Fprintln(file, raw)
		if e != nil {
			break
		}
	}
	if e == nil {
		e = rows.Err()
	}
	rows.Close()
	if e != nil {
		return e
	}
	if e = file.Sync(); e != nil {
		return e
	}
	if e = file.Close(); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(output))
	if e != nil {
		return e
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return e
	}
	ok = true
	return nil
}

// Status is a saved observation. Freshness is recalculated at read time; it does
// not query the witness or claim an offline observation is a fresh remote head.
func Status(directory string, cfg Config) (Health, error) {
	db, e := openDB(directory, true)
	if e != nil {
		return Health{}, e
	}
	defer db.Close()
	var raw string
	var h Health
	if e = db.QueryRow("SELECT record FROM health WHERE id=1").Scan(&raw); e != nil {
		return h, e
	}
	if e = json.Unmarshal([]byte(raw), &h); e != nil {
		return h, e
	}
	h.evaluate(cfg, time.Now())
	return h, nil
}
func (c *Collector) saveHealth(h Health) error {
	raw, e := json.Marshal(h)
	if e != nil {
		return e
	}
	_, e = c.db.Exec("INSERT INTO health VALUES(1,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record", string(raw))
	return e
}
