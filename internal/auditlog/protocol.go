// Package auditlog defines versioned metadata-only audit proofs.
package auditlog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const Profile = "witnessed-audit-v1"
const Zero = "0000000000000000000000000000000000000000000000000000000000000000"

type Event struct {
	LogicalKeyID    string `json:"logical_key_id,omitempty"`
	LogicalKeyEpoch string `json:"logical_key_epoch,omitempty"`
	ID              int64  `json:"id"`
	At              string `json:"at"`
	Actor           string `json:"actor"`
	Function        string `json:"function"`
	Token           string `json:"token"`
	Mechanism       uint64 `json:"mechanism"`
	Status          string `json:"status"`
	RV              uint64 `json:"rv"`
	Reason          string `json:"reason"`
	Executed        *bool  `json:"executed"`
}
type Record struct {
	RecordedAt string `json:"recorded_at"`
	Version    int    `json:"version"`
	Stream     string `json:"stream"`
	Sequence   int64  `json:"sequence"`
	Previous   string `json:"previous"`
	Kind       string `json:"kind"`
	Event      Event  `json:"event"`
	Hash       string `json:"hash"`
}
type Link struct {
	Stream   string `json:"stream"`
	Sequence int64  `json:"sequence"`
	Previous string `json:"previous"`
	Head     string `json:"head"`
}
type Checkpoint struct {
	Version   int    `json:"version"`
	Stream    string `json:"stream"`
	Sequence  int64  `json:"sequence"`
	Head      string `json:"head"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}
type Query struct {
	Stream string `json:"stream"`
	Nonce  string `json:"nonce"`
}

func Digest(value []byte) string { h := sha256.Sum256(value); return hex.EncodeToString(h[:]) }
func ValidDigest(value string) bool {
	b, e := hex.DecodeString(value)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == value
}
func ValidStream(value string) bool { return ValidDigest(value) }
func (r Record) Sum() string {
	r.Hash = ""
	b, _ := json.Marshal(r)
	return Digest(append([]byte("hsm-audit-record-v1\n"), b...))
}
func (r Record) Validate(stream string, sequence int64, previous string) error {
	if r.Version != 1 || r.Stream != stream || !ValidStream(stream) || r.Sequence != sequence || sequence < 1 || r.Previous != previous || !ValidDigest(r.Hash) || r.Hash != r.Sum() {
		return errors.New("audit chain mismatch")
	}
	if _, e := time.Parse(time.RFC3339Nano, r.RecordedAt); e != nil {
		return errors.New("invalid audit record time")
	}
	if r.Kind != "intent" && r.Kind != "completion" && r.Kind != "baseline" {
		return errors.New("unknown audit record kind")
	}
	if r.Event.ID < 1 || r.Event.At == "" || len(r.Event.Actor) > 512 || len(r.Event.Function) > 256 || len(r.Event.Token) > 64 || len(r.Event.Reason) > 4096 || r.Event.LogicalKeyEpoch != "" && (!ValidDigest(r.Event.LogicalKeyEpoch) || r.Event.LogicalKeyID == "") {
		return errors.New("invalid audit metadata")
	}
	return nil
}
func (c Checkpoint) bytes() []byte {
	c.Signature = ""
	b, _ := json.Marshal(c)
	return append([]byte("hsm-audit-checkpoint-v1\n"), b...)
}
func (c *Checkpoint) Sign(key ed25519.PrivateKey) {
	c.Signature = hex.EncodeToString(ed25519.Sign(key, c.bytes()))
}
func (c Checkpoint) Verify(key ed25519.PublicKey, stream, nonce string) error {
	signature, e := hex.DecodeString(c.Signature)
	if e != nil || c.Version != 1 || c.Stream != stream || c.Nonce != nonce || c.Sequence < 0 || !ValidDigest(c.Head) || (c.Sequence == 0 && c.Head != Zero) || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, c.bytes(), signature) {
		return errors.New("witness checkpoint verification failed")
	}
	return nil
}
func Decode(reader io.Reader, value any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(value); e != nil {
		return errors.New("invalid audit protocol JSON")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("one audit protocol object required")
	}
	return nil
}
