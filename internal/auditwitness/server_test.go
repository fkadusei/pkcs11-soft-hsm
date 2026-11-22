package auditwitness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"example.com/soft-hsm/internal/auditlog"
)

func TestWitnessRejectsForksGapsAndObserverWrites(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	writer, reader := auditlog.Digest([]byte("writer")), auditlog.Digest([]byte("reader"))
	stream := auditlog.Digest([]byte("stream"))
	directory := t.TempDir()
	server, e := Open(directory, stream, key, writer, reader)
	if e != nil {
		t.Fatal(e)
	}
	defer server.DB.Close()
	handler := server.Handler()
	request := func(path, credential string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	first := auditlog.Link{Stream: stream, Sequence: 1, Previous: auditlog.Zero, Head: auditlog.Digest([]byte("first"))}
	if w := request("/v1/commit", reader, first); w.Code != 401 {
		t.Fatal("observer appended", w.Code)
	}
	for i := 0; i < 2; i++ {
		if w := request("/v1/commit", writer, first); w.Code != 200 {
			t.Fatal("append/idempotent retry failed", w.Code)
		}
	}
	for _, link := range []auditlog.Link{{Stream: stream, Sequence: 1, Previous: auditlog.Zero, Head: auditlog.Digest([]byte("fork"))}, {Stream: stream, Sequence: 3, Previous: first.Head, Head: auditlog.Digest([]byte("gap"))}, {Stream: stream, Sequence: 2, Previous: auditlog.Zero, Head: auditlog.Digest([]byte("wrong parent"))}} {
		if w := request("/v1/commit", writer, link); w.Code != 409 {
			t.Fatal("fork/gap admitted", w.Code)
		}
	}
	nonce := auditlog.Digest([]byte("fresh nonce"))
	w := request("/v1/head", reader, auditlog.Query{Stream: stream, Nonce: nonce})
	var checkpoint auditlog.Checkpoint
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &checkpoint) != nil || checkpoint.Verify(key.Public().(ed25519.PublicKey), stream, nonce) != nil {
		t.Fatal("fresh observer checkpoint failed")
	}
	server.DB.Close()
	reopened, e := Open(directory, stream, key, writer, reader)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.DB.Close()
	sequence, head, e := reopened.head()
	if e != nil || sequence != 1 || head != first.Head {
		t.Fatal("witness persistence lost")
	}
}

func TestObserverOnlyRecoveryCannotCommitWithAnyCredential(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	stream, writer, reader := auditlog.Digest([]byte("stream")), auditlog.Digest([]byte("writer")), auditlog.Digest([]byte("reader"))
	s, e := Open(t.TempDir(), stream, key, writer, reader)
	if e != nil {
		t.Fatal(e)
	}
	defer s.DB.Close()
	handler := s.ObserverOnlyHandler()
	for _, credential := range []string{writer, reader, "invalid"} {
		link := auditlog.Link{Stream: stream, Sequence: 1, Previous: auditlog.Zero, Head: auditlog.Digest([]byte("never appended"))}
		raw, _ := json.Marshal(link)
		r := httptest.NewRequest("POST", "/v1/commit", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 405 {
			t.Fatal("recovery listener accepted commit", w.Code)
		}
	}
	nonce := auditlog.Digest([]byte("fresh recovery nonce"))
	raw, _ := json.Marshal(auditlog.Query{Stream: stream, Nonce: nonce})
	r := httptest.NewRequest("POST", "/v1/head", bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+reader)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	var cp auditlog.Checkpoint
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cp) != nil || cp.Sequence != 0 || cp.Verify(key.Public().(ed25519.PublicKey), stream, nonce) != nil {
		t.Fatal("recovery observer lost signed genesis")
	}
}
