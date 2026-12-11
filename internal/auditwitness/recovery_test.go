package auditwitness

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

type recoveryFixture struct {
	options    RecoveryOptions
	identity   *age.X25519Identity
	files      map[string][]byte
	checkpoint auditlog.Checkpoint
	manifest   stateManifest
}

func fixture(t *testing.T) recoveryFixture {
	t.Helper()
	parent := t.TempDir()
	if e := os.Chmod(parent, 0700); e != nil {
		t.Fatal(e)
	}
	public, key, _ := ed25519.GenerateKey(rand.Reader)
	pin := hex.EncodeToString(public)
	stream := auditlog.Digest([]byte("synthetic stream"))
	writer := auditlog.Digest([]byte("writer"))
	reader := auditlog.Digest([]byte("reader"))
	source := filepath.Join(parent, "source")
	s, e := Open(source, stream, key, writer, reader)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.DB.Exec("INSERT INTO checkpoints VALUES(1,?,?)", auditlog.Zero, auditlog.Digest([]byte("first")))
	if e != nil {
		t.Fatal(e)
	}
	snapshot := filepath.Join(parent, "snapshot.sqlite")
	if _, e = s.DB.Exec("VACUUM INTO ?", snapshot); e != nil {
		t.Fatal(e)
	}
	s.DB.Close()
	db, e := os.ReadFile(snapshot)
	if e != nil {
		t.Fatal(e)
	}
	files := map[string][]byte{"signing.seed": []byte(hex.EncodeToString(key.Seed()) + "\n"), "public.key": []byte(pin + "\n"), "stream.id": []byte(stream + "\n"), "writer.key": []byte(writer + "\n"), "reader.key": []byte(reader + "\n"), "witness.sqlite": db}
	cp := auditlog.Checkpoint{Version: 1, Stream: stream, Sequence: 1, Head: auditlog.Digest([]byte("first")), Nonce: auditlog.Digest([]byte("retained nonce"))}
	cp.Sign(key)
	raw, _ := json.Marshal(cp)
	cpPath := filepath.Join(parent, "checkpoint.json")
	if e = privatefile.Write(cpPath, raw); e != nil {
		t.Fatal(e)
	}
	identity, _ := age.GenerateX25519Identity()
	identityPath := filepath.Join(parent, "identity.key")
	if e = privatefile.Write(identityPath, []byte(identity.String())); e != nil {
		t.Fatal(e)
	}
	return recoveryFixture{options: RecoveryOptions{IdentityFile: identityPath, PublicKey: pin, CheckpointFile: cpPath, Target: filepath.Join(parent, "restored")}, identity: identity, files: files, checkpoint: cp, manifest: stateManifest{Kind: "hsm-lab-witness-custody", Version: 1, Stream: stream, PublicKey: pin, Sequence: cp.Sequence, Head: cp.Head, SQLiteIntegrity: "ok", SQLiteBackupAPI: true}}
}
func (f recoveryFixture) archive(t *testing.T, extra *tar.Header) RecoveryOptions {
	t.Helper()
	m := f.manifest
	for _, name := range stateNames {
		b, ok := f.files[name]
		if ok {
			m.Files = append(m.Files, stateEntry{Path: name, Size: int64(len(b)), SHA256: auditlog.Digest(b)})
		}
	}
	manifest, _ := json.Marshal(m)
	var plain bytes.Buffer
	tw := tar.NewWriter(&plain)
	for _, name := range append([]string{"manifest.json"}, stateNames...) {
		b := f.files[name]
		if name == "manifest.json" {
			b = manifest
		}
		if b == nil {
			continue
		}
		if e := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(b)), Typeflag: tar.TypeReg}); e != nil {
			t.Fatal(e)
		}
		tw.Write(b)
	}
	if extra != nil {
		if e := tw.WriteHeader(extra); e != nil {
			t.Fatal(e)
		}
		if extra.Size > 0 {
			tw.Write(make([]byte, extra.Size))
		}
	}
	tw.Close()
	var ciphertext bytes.Buffer
	w, e := age.Encrypt(&ciphertext, f.identity.Recipient())
	if e != nil {
		t.Fatal(e)
	}
	w.Write(plain.Bytes())
	w.Close()
	o := f.options
	o.Archive = filepath.Join(filepath.Dir(o.Target), "witness.age")
	os.WriteFile(o.Archive, ciphertext.Bytes(), 0600)
	o.ArchiveSHA256 = auditlog.Digest(ciphertext.Bytes())
	return o
}
func TestRecoverWitnessExactBoundaryAndNoOverwrite(t *testing.T) {
	f := fixture(t)
	o := f.archive(t, nil)
	r, e := Recover(o)
	if e != nil || r.Sequence != 1 || r.Verdict != "PASS" || r.LiveActivation {
		t.Fatalf("recover: %v", e)
	}
	for _, name := range stateNames {
		b, e := os.ReadFile(filepath.Join(o.Target, name))
		if e != nil || !bytes.Equal(b, f.files[name]) {
			t.Fatal("state changed")
		}
		fi, _ := os.Stat(filepath.Join(o.Target, name))
		if fi.Mode().Perm() != 0600 {
			t.Fatal("nonprivate recovery file")
		}
	}
	if _, e = Recover(o); e == nil {
		t.Fatal("overwrote existing target")
	}
}

func TestRecoveredWitnessCannotWriteWithoutObserverOnlyCLIFlag(t *testing.T) {
	f := fixture(t)
	o := f.archive(t, nil)
	if _, e := Recover(o); e != nil {
		t.Fatal(e)
	}
	seed, e := hex.DecodeString(strings.TrimSpace(string(f.files["signing.seed"])))
	if e != nil {
		t.Fatal(e)
	}
	key := ed25519.NewKeyFromSeed(seed)
	s, e := Open(o.Target, f.manifest.Stream, key, strings.TrimSpace(string(f.files["writer.key"])), strings.TrimSpace(string(f.files["reader.key"])))
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	link := auditlog.Link{Stream: f.manifest.Stream, Sequence: 2, Previous: f.checkpoint.Head, Head: auditlog.Digest([]byte("must not be admitted"))}
	raw, _ := json.Marshal(link)
	request := httptest.NewRequest("POST", "/v1/commit", bytes.NewReader(raw))
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(f.files["writer.key"])))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, request)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatal("recovered authority admitted a commit without --observer-only")
	}
	sequence, _, e := s.head()
	if e != nil || sequence != 1 {
		t.Fatal("recovered history advanced")
	}
	if e = os.WriteFile(filepath.Join(o.Target, RecoveryFence), []byte("invalid marker"), 0600); e != nil {
		t.Fatal(e)
	}
	if bad, e := Open(o.Target, f.manifest.Stream, key, strings.TrimSpace(string(f.files["writer.key"])), strings.TrimSpace(string(f.files["reader.key"]))); e == nil {
		bad.DB.Close()
		t.Fatal("invalid fence admitted")
	}
}
func TestRecoverRejectsCiphertextIdentityAndAnchorChanges(t *testing.T) {
	for _, which := range []string{"wrong-key", "corrupt-authenticated-ciphertext", "wrong-hash", "wrong-public-pin", "modified-checkpoint"} {
		t.Run(which, func(t *testing.T) {
			f := fixture(t)
			o := f.archive(t, nil)
			switch which {
			case "wrong-key":
				other, _ := age.GenerateX25519Identity()
				os.WriteFile(o.IdentityFile, []byte(other.String()), 0600)
			case "corrupt-authenticated-ciphertext":
				b, _ := os.ReadFile(o.Archive)
				b[len(b)-1] ^= 1
				os.WriteFile(o.Archive, b, 0600)
				o.ArchiveSHA256 = auditlog.Digest(b)
			case "wrong-hash":
				o.ArchiveSHA256 = auditlog.Zero
			case "wrong-public-pin":
				o.PublicKey = auditlog.Zero
			case "modified-checkpoint":
				f.checkpoint.Sequence++
				b, _ := json.Marshal(f.checkpoint)
				os.WriteFile(o.CheckpointFile, b, 0600)
			}
			if _, e := Recover(o); e == nil {
				t.Fatal("bad evidence accepted")
			}
			if _, e := os.Lstat(o.Target); !os.IsNotExist(e) {
				t.Fatal("failed restore published a target")
			}
		})
	}
}
func TestRecoverRejectsUnsafeMembersAndInconsistentState(t *testing.T) {
	for _, which := range []string{"traversal", "symlink", "hardlink", "duplicate", "missing-db", "wrong-seed", "invalid-db", "wrong-stream", "manifest-boundary", "db-identity", "db-gap", "db-truncated", "oversized-identity"} {
		t.Run(which, func(t *testing.T) {
			f := fixture(t)
			var h *tar.Header
			switch which {
			case "traversal":
				h = &tar.Header{Name: "../escape", Typeflag: tar.TypeReg, Size: 1}
			case "symlink":
				h = &tar.Header{Name: "escape", Typeflag: tar.TypeSymlink, Linkname: "/tmp/escape"}
			case "hardlink":
				h = &tar.Header{Name: "escape", Typeflag: tar.TypeLink, Linkname: "witness.sqlite"}
			case "duplicate":
				h = &tar.Header{Name: "public.key", Typeflag: tar.TypeReg, Size: 1}
			case "missing-db":
				delete(f.files, "witness.sqlite")
			case "oversized-identity":
				f.files["signing.seed"] = append(f.files["signing.seed"], []byte(strings.Repeat(" ", 8192))...)
			case "wrong-seed":
				f.files["signing.seed"] = []byte(auditlog.Zero)
			case "invalid-db":
				f.files["witness.sqlite"] = []byte("corrupt SQLite")
			case "wrong-stream":
				f.files["stream.id"] = []byte(auditlog.Zero)
			case "manifest-boundary":
				f.manifest.Sequence++
			case "db-identity", "db-gap", "db-truncated":
				path := filepath.Join(filepath.Dir(f.options.Target), "changed.sqlite")
				if e := os.WriteFile(path, f.files["witness.sqlite"], 0600); e != nil {
					t.Fatal(e)
				}
				db, e := sql.Open("sqlite3", path)
				if e != nil {
					t.Fatal(e)
				}
				query := map[string]string{"db-identity": "UPDATE identity SET public_key='wrong'", "db-gap": "UPDATE checkpoints SET sequence=2", "db-truncated": "DELETE FROM checkpoints"}[which]
				if _, e = db.Exec(query); e != nil {
					t.Fatal(e)
				}
				db.Close()
				f.files["witness.sqlite"], e = os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
			}
			o := f.archive(t, h)
			if _, e := Recover(o); e == nil {
				t.Fatal("unsafe state accepted")
			}
			if _, e := os.Lstat(o.Target); !os.IsNotExist(e) {
				t.Fatal("rejected archive left target")
			}
		})
	}
}
func TestRecoverDoesNotReplaceEmptyTargetOrAcceptSymlinkArchive(t *testing.T) {
	f := fixture(t)
	o := f.archive(t, nil)
	os.Mkdir(o.Target, 0700)
	if _, e := Recover(o); e == nil {
		t.Fatal("empty target replaced")
	}
	os.Remove(o.Target)
	link := o.Archive + "-link"
	os.Symlink(o.Archive, link)
	o.Archive = link
	if _, e := Recover(o); e == nil {
		t.Fatal("symlink archive accepted")
	}
}

func TestRecoverAcceptsStandardAgeIdentityComments(t *testing.T) {
	f := fixture(t)
	o := f.archive(t, nil)
	if e := os.WriteFile(o.IdentityFile, []byte("# created: synthetic fixture\n# public key: "+f.identity.Recipient().String()+"\n"+f.identity.String()+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := Recover(o); e != nil {
		t.Fatal(e)
	}
}
