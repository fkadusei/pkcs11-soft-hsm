// Package auditwitness retains checkpoints in a separately administered store.
package auditwitness

import (
	"crypto/ed25519"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
	_ "github.com/mattn/go-sqlite3"
)

type Server struct {
	DB             *sql.DB
	stream         string
	key            ed25519.PrivateKey
	writer, reader string
	mu             sync.Mutex
	recovered      bool
}

const RecoveryFence = "observer-only-recovery.flag"
const recoveryFenceContents = "hsm-witness-observer-only-recovery-v1\n"

func Open(directory, stream string, key ed25519.PrivateKey, writer, reader string) (*Server, error) {
	recovered := false
	if _, e := os.Lstat(filepath.Join(directory, RecoveryFence)); !os.IsNotExist(e) {
		value, e := privatefile.Read(filepath.Join(directory, RecoveryFence))
		if e != nil || string(value) != recoveryFenceContents {
			return nil, errors.New("invalid witness recovery fence")
		}
		recovered = true
	}
	if !auditlog.ValidStream(stream) || len(key) != ed25519.PrivateKeySize || !auditlog.ValidDigest(writer) || !auditlog.ValidDigest(reader) || writer == reader {
		return nil, errors.New("invalid witness identity configuration")
	}
	if e := os.MkdirAll(directory, 0700); e != nil {
		return nil, e
	}
	db, e := sql.Open("sqlite3", filepath.Join(directory, "witness.sqlite")+"?_journal_mode=WAL&_synchronous=FULL&_busy_timeout=5000")
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	ok := false
	defer func() {
		if !ok {
			db.Close()
		}
	}()
	_, e = db.Exec(`CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY CHECK(id=1),stream TEXT NOT NULL,public_key TEXT NOT NULL); CREATE TABLE IF NOT EXISTS checkpoints(sequence INTEGER PRIMARY KEY,previous TEXT NOT NULL,head TEXT NOT NULL);`)
	if e != nil {
		return nil, e
	}
	public := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	var savedStream, savedPublic string
	e = db.QueryRow("SELECT stream,public_key FROM identity WHERE id=1").Scan(&savedStream, &savedPublic)
	if e == sql.ErrNoRows {
		_, e = db.Exec("INSERT INTO identity VALUES(1,?,?)", stream, public)
		savedStream, savedPublic = stream, public
	}
	if e != nil {
		return nil, e
	}
	if savedStream != stream || savedPublic != public {
		return nil, errors.New("witness identity differs from retained state")
	}
	rows, e := db.Query("SELECT sequence,previous,head FROM checkpoints ORDER BY sequence")
	if e != nil {
		return nil, e
	}
	seq, previous := int64(0), auditlog.Zero
	for rows.Next() {
		var next int64
		var prev, head string
		if e = rows.Scan(&next, &prev, &head); e != nil {
			break
		}
		if next != seq+1 || prev != previous || !auditlog.ValidDigest(head) {
			e = errors.New("witness checkpoint history is inconsistent")
			break
		}
		seq, previous = next, head
	}
	if e == nil {
		e = rows.Err()
	}
	rows.Close()
	if e != nil {
		return nil, e
	}
	ok = true
	return &Server{DB: db, stream: stream, key: key, writer: auditlog.Digest([]byte(writer)), reader: auditlog.Digest([]byte(reader)), recovered: recovered}, nil
}
func (s *Server) authorized(r *http.Request, write bool) bool {
	supplied := auditlog.Digest([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	writer := subtle.ConstantTimeCompare([]byte(supplied), []byte(s.writer)) == 1
	reader := subtle.ConstantTimeCompare([]byte(supplied), []byte(s.reader)) == 1
	return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") && (writer || reader && !write)
}
func (s *Server) head() (int64, string, error) {
	var sequence int64
	head := auditlog.Zero
	e := s.DB.QueryRow("SELECT sequence,head FROM checkpoints ORDER BY sequence DESC LIMIT 1").Scan(&sequence, &head)
	if e == sql.ErrNoRows {
		return 0, auditlog.Zero, nil
	}
	return sequence, head, e
}
func reply(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
func (s *Server) signed(sequence int64, head, nonce string) auditlog.Checkpoint {
	c := auditlog.Checkpoint{Version: 1, Stream: s.stream, Sequence: sequence, Head: head, Nonce: nonce}
	c.Sign(s.key)
	return c
}
func (s *Server) Handler() http.Handler {
	return s.handler(s.recovered)
}

// ObserverOnlyHandler cannot append, even with the original writer credential.
// It is for isolated recovery inspection, never for admitting HSM operations.
func (s *Server) ObserverOnlyHandler() http.Handler {
	return s.handler(true)
}

func (s *Server) handler(observerOnly bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if s.DB.Ping() != nil {
			reply(w, 503, map[string]string{"error": "witness store unavailable"})
			return
		}
		reply(w, 200, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("POST /v1/head", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r, false) {
			reply(w, 401, map[string]string{"error": "authentication required"})
			return
		}
		var q auditlog.Query
		if auditlog.Decode(http.MaxBytesReader(w, r.Body, 8192), &q) != nil || q.Stream != s.stream || !auditlog.ValidDigest(q.Nonce) {
			reply(w, 400, map[string]string{"error": "invalid checkpoint query"})
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		sequence, head, e := s.head()
		if e != nil {
			reply(w, 503, map[string]string{"error": "witness store unavailable"})
			return
		}
		reply(w, 200, s.signed(sequence, head, q.Nonce))
	})
	mux.HandleFunc("POST /v1/commit", func(w http.ResponseWriter, r *http.Request) {
		if observerOnly {
			reply(w, http.StatusMethodNotAllowed, map[string]string{"error": "commits disabled in observer-only recovery mode"})
			return
		}
		if !s.authorized(r, true) {
			reply(w, 401, map[string]string{"error": "writer authentication required"})
			return
		}
		var link auditlog.Link
		if auditlog.Decode(http.MaxBytesReader(w, r.Body, 8192), &link) != nil || link.Stream != s.stream || link.Sequence < 1 || !auditlog.ValidDigest(link.Previous) || !auditlog.ValidDigest(link.Head) {
			reply(w, 400, map[string]string{"error": "invalid checkpoint link"})
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		sequence, head, e := s.head()
		if e != nil {
			reply(w, 503, map[string]string{"error": "witness store unavailable"})
			return
		}
		if link.Sequence <= sequence {
			var prev, saved string
			e = s.DB.QueryRow("SELECT previous,head FROM checkpoints WHERE sequence=?", link.Sequence).Scan(&prev, &saved)
			if e == nil && prev == link.Previous && saved == link.Head {
				reply(w, 200, s.signed(link.Sequence, link.Head, ""))
				return
			}
		}
		if link.Sequence != sequence+1 || link.Previous != head {
			reply(w, 409, map[string]string{"error": "checkpoint fork, gap or rollback rejected"})
			return
		}
		if _, e = s.DB.Exec("INSERT INTO checkpoints VALUES(?,?,?)", link.Sequence, link.Previous, link.Head); e != nil {
			reply(w, 503, map[string]string{"error": "witness persistence unavailable"})
			return
		}
		reply(w, 200, s.signed(link.Sequence, link.Head, ""))
	})
	return mux
}
