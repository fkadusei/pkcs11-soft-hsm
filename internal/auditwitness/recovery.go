package auditwitness

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
	"filippo.io/age"
)

const recoveryLimit = 16 << 20

var stateNames = []string{"public.key", "reader.key", "signing.seed", "stream.id", "witness.sqlite", "writer.key"}

type RecoveryOptions struct {
	Archive, IdentityFile, ArchiveSHA256, PublicKey, CheckpointFile, Target string
}

type RecoveryReceipt struct {
	Version        int    `json:"version"`
	Verdict        string `json:"verdict"`
	Sequence       int64  `json:"sequence"`
	ValidatedFiles int    `json:"validated_files"`
	LiveActivation bool   `json:"live_activation_performed"`
}

type stateEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type stateManifest struct {
	Kind            string       `json:"kind"`
	Version         int          `json:"version"`
	Stream          string       `json:"stream"`
	PublicKey       string       `json:"public_key"`
	Sequence        int64        `json:"sequence"`
	Head            string       `json:"head"`
	SQLiteIntegrity string       `json:"sqlite_integrity"`
	SQLiteBackupAPI bool         `json:"sqlite_backup_api"`
	Files           []stateEntry `json:"files"`
}

// Recover authenticates and validates a bounded witness-only snapshot before
// publishing files into a new directory. It never starts a listener, contacts a
// witness, initializes an identity, or mutates an HSM store.
func Recover(o RecoveryOptions) (receipt RecoveryReceipt, err error) {
	// Errors deliberately do not include filenames, database rows or secret bytes.
	phase := "options"
	defer func() {
		if err != nil {
			err = errors.New("witness recovery rejected at " + phase + "; check trusted evidence, private inputs and new target")
		}
	}()
	if !auditlog.ValidDigest(o.ArchiveSHA256) || !auditlog.ValidDigest(o.PublicKey) || !filepath.IsAbs(o.Target) || privatefile.Available(o.Target) != nil {
		return receipt, errors.New("invalid recovery options")
	}
	parent := filepath.Dir(o.Target)
	parentInfo, e := os.Lstat(parent)
	if e != nil || !parentInfo.IsDir() || parentInfo.Mode().Perm()&0077 != 0 || parentInfo.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return receipt, errors.New("private target parent required")
	}
	phase = "signed-checkpoint"
	raw, e := privatefile.Read(o.CheckpointFile)
	if e != nil {
		return receipt, e
	}
	var checkpoint auditlog.Checkpoint
	public, _ := hex.DecodeString(o.PublicKey)
	if auditlog.Decode(bytes.NewReader(raw), &checkpoint) != nil || !auditlog.ValidStream(checkpoint.Stream) || checkpoint.Verify(ed25519.PublicKey(public), checkpoint.Stream, checkpoint.Nonce) != nil {
		return receipt, errors.New("trusted signed checkpoint required")
	}
	phase = "age-identity"
	keyRaw, e := privatefile.Read(o.IdentityFile)
	if e != nil {
		return receipt, e
	}
	identities, e := age.ParseIdentities(bytes.NewReader(keyRaw))
	if e != nil || len(identities) != 1 {
		return receipt, errors.New("one X25519 recovery identity required")
	}
	key, ok := identities[0].(*age.X25519Identity)
	if !ok {
		return receipt, errors.New("X25519 recovery identity required")
	}
	phase = "ciphertext-digest"
	f, e := os.OpenFile(o.Archive, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return receipt, e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > recoveryLimit+(1<<20) {
		return receipt, errors.New("bounded regular archive required")
	}
	ciphertext, e := io.ReadAll(io.LimitReader(f, recoveryLimit+(1<<20)+1))
	if e != nil || auditlog.Digest(ciphertext) != o.ArchiveSHA256 {
		return receipt, errors.New("ciphertext digest differs")
	}
	phase = "age-authentication"
	reader, e := age.Decrypt(bytes.NewReader(ciphertext), key)
	if e != nil {
		return receipt, e
	}
	plain, e := io.ReadAll(io.LimitReader(reader, recoveryLimit+1))
	if e != nil || len(plain) > recoveryLimit {
		return receipt, errors.New("authentication or size limit failed")
	}
	// Full AEAD authentication precedes parsing or creating the target.
	phase = "archive-members"
	files := map[string][]byte{}
	allowed := map[string]bool{"manifest.json": true}
	for _, name := range stateNames {
		allowed[name] = true
	}
	tr := tar.NewReader(bytes.NewReader(plain))
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return receipt, e
		}
		if !allowed[h.Name] || files[h.Name] != nil || h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > recoveryLimit || len(h.PAXRecords) != 0 || h.Linkname != "" {
			return receipt, errors.New("unsafe archive member")
		}
		limit := int64(8192) // Same bound as the running witness's privatefile.Read.
		if h.Name == "manifest.json" {
			limit = 65536
		}
		if h.Name != "witness.sqlite" && h.Size > limit {
			return receipt, errors.New("oversized metadata")
		}
		b, e := io.ReadAll(tr)
		if e != nil || int64(len(b)) != h.Size {
			return receipt, errors.New("incomplete member")
		}
		files[h.Name] = b
	}
	if len(files) != len(allowed) {
		return receipt, errors.New("incomplete witness state")
	}
	phase = "manifest"
	var manifest stateManifest
	if auditlog.Decode(bytes.NewReader(files["manifest.json"]), &manifest) != nil || manifest.Kind != "hsm-lab-witness-custody" || manifest.Version != 1 || manifest.SQLiteIntegrity != "ok" || !manifest.SQLiteBackupAPI || manifest.Stream != checkpoint.Stream || manifest.PublicKey != o.PublicKey || manifest.Sequence != checkpoint.Sequence || manifest.Head != checkpoint.Head || len(manifest.Files) != len(stateNames) {
		return receipt, errors.New("manifest evidence differs")
	}
	seen := map[string]bool{}
	for _, entry := range manifest.Files {
		if entry.Path == "manifest.json" || !allowed[entry.Path] || seen[entry.Path] || entry.Size != int64(len(files[entry.Path])) || auditlog.Digest(files[entry.Path]) != entry.SHA256 {
			return receipt, errors.New("member manifest differs")
		}
		seen[entry.Path] = true
	}
	phase = "signing-identity"
	value := func(name string) string { return strings.TrimSpace(string(files[name])) }
	seed, e := hex.DecodeString(value("signing.seed"))
	if e != nil || len(seed) != ed25519.SeedSize {
		return receipt, errors.New("invalid signing identity")
	}
	derived := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if hex.EncodeToString(derived) != o.PublicKey || value("public.key") != o.PublicKey || value("stream.id") != checkpoint.Stream || !auditlog.ValidDigest(value("reader.key")) || !auditlog.ValidDigest(value("writer.key")) || value("reader.key") == value("writer.key") {
		return receipt, errors.New("identity or credentials differ")
	}
	stage, e := os.MkdirTemp(parent, ".witness-recovery-")
	if e != nil {
		return receipt, e
	}
	defer os.RemoveAll(stage)
	for _, name := range stateNames {
		if e = privatefile.Write(filepath.Join(stage, name), files[name]); e != nil {
			return receipt, e
		}
	}
	phase = "checkpoint-database"
	if e = validateRecoveryDB(filepath.Join(stage, "witness.sqlite"), o.PublicKey, checkpoint); e != nil {
		return receipt, e
	}
	// Exclusive mkdir preserves even an empty pre-existing target. This is
	// preparation, not atomic service activation; only a PASS receipt admits use.
	phase = "new-target"
	if e = os.Mkdir(o.Target, 0700); e != nil {
		return receipt, e
	}
	ok = false
	defer func() {
		if !ok {
			_ = os.RemoveAll(o.Target)
		}
	}()
	// A restored matching snapshot is not evidence of the latest high-water
	// mark. Never let a recovered authority silently admit new signatures.
	if e = privatefile.Write(filepath.Join(o.Target, RecoveryFence), []byte(recoveryFenceContents)); e != nil {
		return receipt, e
	}
	for _, name := range stateNames {
		if e = os.Rename(filepath.Join(stage, name), filepath.Join(o.Target, name)); e != nil {
			return receipt, e
		}
	}
	dir, e := os.Open(o.Target)
	if e != nil {
		return receipt, e
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return receipt, e
	}
	parentDir, e := os.Open(parent)
	if e != nil {
		return receipt, e
	}
	e = parentDir.Sync()
	parentDir.Close()
	if e != nil {
		return receipt, e
	}
	ok = true
	return RecoveryReceipt{Version: 1, Verdict: "PASS", Sequence: checkpoint.Sequence, ValidatedFiles: len(stateNames)}, nil
}

func validateRecoveryDB(path, public string, expected auditlog.Checkpoint) error {
	u := &url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "ro")
	q.Set("immutable", "1")
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite3", u.String())
	if e != nil {
		return e
	}
	defer db.Close()
	var integrity, stream, pin string
	var count int
	if e = db.QueryRow("PRAGMA integrity_check").Scan(&integrity); e != nil || integrity != "ok" {
		return errors.New("database integrity failed")
	}
	if e = db.QueryRow("SELECT count(*) FROM identity").Scan(&count); e != nil || count != 1 {
		return errors.New("database identity count differs")
	}
	if e = db.QueryRow("SELECT stream,public_key FROM identity WHERE id=1").Scan(&stream, &pin); e != nil || stream != expected.Stream || pin != public {
		return errors.New("database identity differs")
	}
	rows, e := db.Query("SELECT sequence,previous,head FROM checkpoints ORDER BY sequence")
	if e != nil {
		return e
	}
	defer rows.Close()
	sequence, head := int64(0), auditlog.Zero
	for rows.Next() {
		var next int64
		var previous, current string
		if e = rows.Scan(&next, &previous, &current); e != nil {
			return e
		}
		if next != sequence+1 || previous != head || !auditlog.ValidDigest(current) {
			return errors.New("checkpoint history differs")
		}
		sequence, head = next, current
	}
	if rows.Err() != nil || sequence != expected.Sequence || head != expected.Head {
		return errors.New("checkpoint boundary differs")
	}
	return nil
}
