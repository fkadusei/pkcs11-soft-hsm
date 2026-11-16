package auditlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExportRejectsChangesOmissionAndTruncation(t *testing.T) {
	stream := Digest([]byte("stream"))
	var records []Record
	previous := Zero
	for index := int64(1); index <= 3; index++ {
		r := Record{Version: 1, Stream: stream, Sequence: index, Previous: previous, RecordedAt: time.Now().UTC().Format(time.RFC3339Nano), Kind: "intent", Event: Event{ID: index, At: time.Now().UTC().Format(time.RFC3339Nano), Function: "C_Sign", Actor: "app", Status: "intent"}}
		r.Hash = r.Sum()
		records = append(records, r)
		previous = r.Hash
	}
	head := Checkpoint{Version: 1, Stream: stream, Sequence: 3, Head: previous}
	encode := func(rows []Record) *bytes.Buffer {
		b := new(bytes.Buffer)
		for _, r := range rows {
			json.NewEncoder(b).Encode(r)
		}
		return b
	}
	if _, e := VerifyExport(encode(records), head); e != nil {
		t.Fatal(e)
	}
	for _, rows := range [][]Record{records[:2], records[1:], {records[0], records[2]}, {records[1], records[0], records[2]}} {
		if _, e := VerifyExport(encode(rows), head); e == nil {
			t.Fatal("incomplete/reordered export verified")
		}
	}
	changed := append([]Record(nil), records...)
	changed[1].Event.Actor = "changed"
	if _, e := VerifyExport(encode(changed), head); e == nil {
		t.Fatal("modified record verified")
	}
	changed[1].Hash = changed[1].Sum()
	changed[2].Previous = changed[1].Hash
	changed[2].Hash = changed[2].Sum()
	if _, e := VerifyExport(encode(changed), head); e == nil {
		t.Fatal("locally rebuilt chain defeated independent witness")
	}
}
func TestCheckpointNonceAndPinRequired(t *testing.T) {
	public, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	stream, nonce := Digest([]byte("stream")), Digest([]byte("nonce"))
	c := Checkpoint{Version: 1, Stream: stream, Sequence: 0, Head: Zero, Nonce: nonce}
	c.Sign(key)
	if e = c.Verify(public, stream, nonce); e != nil {
		t.Fatal(e)
	}
	for _, wrong := range []string{Digest([]byte("new nonce")), ""} {
		if e = c.Verify(public, stream, wrong); e == nil {
			t.Fatal("replayed nonce accepted")
		}
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if e = c.Verify(other, stream, nonce); e == nil {
		t.Fatal("wrong witness pin accepted")
	}
}
func TestClientRejectsUnsafeOriginsAndCredentialFiles(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	directory := t.TempDir()
	credential := filepath.Join(directory, "reader.key")
	os.WriteFile(credential, []byte(Digest([]byte("reader"))), 0600)
	cfg := Config{URL: "http://127.0.0.1:9999", Stream: Digest([]byte("stream")), PublicKey: hex.EncodeToString(public), CredentialFile: credential, AllowLoopbackHTTP: true}
	if _, e := NewClient(cfg); e != nil {
		t.Fatal(e)
	}
	for _, origin := range []string{"http://example.com", "https://name:secret@example.com", "https://example.com?credential=secret", "https://example.com/path", "ftp://127.0.0.1"} {
		next := cfg
		next.URL = origin
		if _, e := NewClient(next); e == nil {
			t.Fatal("unsafe origin accepted")
		}
	}
	os.Chmod(credential, 0644)
	if _, e := NewClient(cfg); e == nil {
		t.Fatal("exposed observer credential accepted")
	}
}

func TestObserverAnchorRejectsWitnessRollbackAndRewrittenHistory(t *testing.T) {
	stream := Digest([]byte("anchor-stream"))
	r := Record{Version: 1, Stream: stream, Sequence: 1, Previous: Zero, RecordedAt: time.Now().UTC().Format(time.RFC3339Nano), Kind: "intent", Event: Event{ID: 1, At: time.Now().UTC().Format(time.RFC3339Nano), Function: "C_Sign", Actor: "app", Status: "intent"}}
	r.Hash = r.Sum()
	retained := Checkpoint{Stream: stream, Sequence: 1, Head: r.Hash}
	encode := func(record Record) *bytes.Buffer { b := new(bytes.Buffer); json.NewEncoder(b).Encode(record); return b }
	if _, e := VerifyExportWithAnchor(encode(r), retained, &retained); e != nil {
		t.Fatal(e)
	}
	if _, e := VerifyExportWithAnchor(bytes.NewReader(nil), Checkpoint{Stream: stream, Sequence: 0, Head: Zero}, &retained); e == nil {
		t.Fatal("witness rollback accepted")
	}
	r.Event.Actor = "rewritten"
	r.Hash = r.Sum()
	newHead := retained
	newHead.Head = r.Hash
	if _, e := VerifyExportWithAnchor(encode(r), newHead, &retained); e == nil {
		t.Fatal("new witness head hid an earlier fork")
	}
}
