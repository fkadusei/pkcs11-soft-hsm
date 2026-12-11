package control

// Stateful signing never trusts a counter rolled back with a token snapshot.
// Every consumed index is an intent in the independently witnessed journal.
// A failed/lost reply burns that index. Verified full-journal recovery therefore
// reconstructs the high-water mark without recomputing any old signature.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"example.com/soft-hsm/internal/auditlog"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/pkcs11"
)

const StatefulMode = "stateful-hbs-v1"
const statefulActor = "stateful-v1"
const statefulPrefix = "stateful:v1:"

// An ordinary management identity may have the same display name as the
// internal actor. Only the reserved operation namespace marks signing state.
func (s *Store) HasStatefulHistory() (bool, error) {
	var present bool
	err := s.DB.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE actor=? AND function LIKE ?)", statefulActor, statefulPrefix+"%").Scan(&present)
	return present, err
}

type StatefulKey struct {
	ID        string `json:"id"`
	Token     string `json:"token"`
	Algorithm string `json:"algorithm"`
	Capacity  uint64 `json:"capacity"`
	Next      uint64 `json:"next_index"`
	Retired   bool   `json:"retired"`
}

type statefulRequest struct {
	PID       int    `json:"pid"`
	Lease     string `json:"lease"`
	Action    string `json:"action"`
	ID        string `json:"id"`
	Token     string `json:"token"`
	Algorithm string `json:"algorithm"`
	Capacity  uint64 `json:"capacity"`
}

type statefulReply struct {
	ReasonCode uint8  `json:"reason_code,omitempty"`
	RV         uint64 `json:"rv"`
	Index      uint64 `json:"index"`
	Remaining  uint64 `json:"remaining"`
}

func statefulMechanism(algorithm string, generation bool) uint64 {
	if algorithm == "LMS" {
		if generation {
			return 0x4032
		}
		return 0x4033
	}
	if algorithm == "XMSS" {
		if generation {
			return 0x4034
		}
		return 0x4036
	}
	return 0
}

// readStatefulKeys is a projection of immutable, verified operation metadata.
// Pending reservation intents count as spent even when no signature escaped.
func (s *Store) readStatefulKeys() (map[string]*StatefulKey, error) {
	rows, err := s.DB.Query("SELECT function,token,mechanism FROM audit WHERE actor=? AND function LIKE ? ORDER BY id", statefulActor, statefulPrefix+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := map[string]*StatefulKey{}
	for rows.Next() {
		var fn, token string
		var mechanism uint64
		if err = rows.Scan(&fn, &token, &mechanism); err != nil {
			return nil, err
		}
		parts := strings.Split(strings.TrimPrefix(fn, statefulPrefix), ":")
		if len(parts) != 3 || !digestString(parts[1]) || token == "" || len(token) > 32 {
			return nil, errors.New("invalid stateful journal binding")
		}
		id := parts[1]
		switch parts[0] {
		case "register":
			algorithm := parts[2]
			capacity := uint64(32)
			if algorithm == "XMSS" {
				capacity = 1024
			}
			if keys[id] != nil || statefulMechanism(algorithm, true) == 0 || mechanism != statefulMechanism(algorithm, true) {
				return nil, errors.New("invalid stateful registration")
			}
			keys[id] = &StatefulKey{ID: id, Token: token, Algorithm: algorithm, Capacity: capacity}
		case "reserve":
			key := keys[id]
			index, e := strconv.ParseUint(parts[2], 10, 64)
			if e != nil || key == nil || key.Token != token || key.Retired || index != key.Next || index >= key.Capacity || mechanism != statefulMechanism(key.Algorithm, false) {
				return nil, errors.New("stateful reservation history differs")
			}
			key.Next++
		case "retire":
			key := keys[id]
			if key == nil || key.Token != token || parts[2] != key.Algorithm || mechanism != 0 {
				return nil, errors.New("invalid stateful retirement")
			}
			key.Retired = true
		default:
			return nil, errors.New("unknown stateful journal operation")
		}
	}
	return keys, rows.Err()
}

func (s *Store) EnableStateful() error {
	if s.auditClient == nil || s.partition != nil || s.keyPolicy {
		return errors.New("stateful signing requires an unpartitioned witnessed store")
	}
	name, _, e := partitionSettings(s.DB)
	if e != nil || name != "" || p2ModeFromDB(s.DB) != "" {
		return errors.New("combined partition/stateful profile is not qualified")
	}
	var mode string
	_ = s.DB.QueryRow("SELECT value FROM settings WHERE name='stateful_profile'").Scan(&mode)
	if mode != "" && mode != StatefulMode {
		return errors.New("unknown stateful profile binding")
	}
	if _, err := s.readStatefulKeys(); err != nil {
		return err
	}
	id, e := s.Intent("platform", "platform:stateful-admit:"+StatefulMode, "", 0)
	if e != nil {
		return e
	}
	executed := false
	if e = s.CompleteExecution(id, "completed", 0, "writable original authority admission; no cryptography", &executed); e != nil {
		return e
	}
	if _, err := s.DB.Exec("INSERT INTO settings(name,value) VALUES('stateful_profile',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", StatefulMode); err != nil {
		return err
	}
	s.stateful = true
	s.statefulGrants = map[string]Call{}
	return nil
}

func (s *Store) cryptoExtensions() []string {
	result := []string{"provider-ec-v1"}
	if s.stateful {
		result = append(result, StatefulMode)
	}
	return result
}

func (s *Store) interfaceCoverage() string {
	if s.stateful {
		return "2.40 subset + 3.2 KEM/HBS subsets"
	}
	return "2.40 subset + 3.2 KEM subset"
}

func (s *Store) verifyStatefulBinding(profile string) error {
	var mode string
	_ = s.DB.QueryRow("SELECT value FROM settings WHERE name='stateful_profile'").Scan(&mode)
	if mode != profile || mode != "" && mode != StatefulMode {
		return errors.New("stateful snapshot binding differs")
	}
	keys, e := s.readStatefulKeys()
	if e != nil {
		return e
	}
	if len(keys) > 0 && mode != StatefulMode {
		return errors.New("stateful history lacks its required profile")
	}
	return nil
}

func (s *Store) statefulGrant(c Call) (string, error) {
	if !s.stateful || c.Token == "" {
		return "", nil
	}
	if c.Function != "C_GetAttributeValue" && c.Function != "C_DestroyObject" && !((c.Function == "C_GenerateKeyPair" || c.Function == "C_Sign" || c.Function == "C_SignFinal") && (c.Mechanism == 0x4032 || c.Mechanism == 0x4033 || c.Mechanism == 0x4034 || c.Mechanism == 0x4036)) {
		return "", nil
	}
	var value [32]byte
	if _, e := rand.Read(value[:]); e != nil {
		return "", e
	}
	grant := hex.EncodeToString(value[:])
	s.statefulGrants[grant] = c
	return grant, nil
}

func (s *Store) statefulOperation(r statefulRequest) statefulReply {
	s.mu.Lock()
	defer s.mu.Unlock()
	deny := statefulReply{RV: pkcs11.CKR_DEVICE_ERROR, ReasonCode: 1}
	c, ok := s.statefulGrants[r.Lease]
	if !s.stateful || !ok || c.PID != r.PID || c.Token != r.Token || !digestString(r.ID) || s.quiesced || s.Faults.Unavailable || s.Faults.AuditUnavailable {
		return deny
	}
	if rv, _ := s.decide(c); rv != 0 {
		deny.ReasonCode = 2
		return deny
	}
	if r.Action == "register" && (c.Function != "C_GenerateKeyPair" || c.Mechanism != statefulMechanism(r.Algorithm, true)) {
		return deny
	}
	if r.Action == "reserve" && ((c.Function != "C_Sign" && c.Function != "C_SignFinal") || c.Mechanism != statefulMechanism(r.Algorithm, false)) {
		return deny
	}
	if r.Action == "query" && c.Function != "C_GetAttributeValue" {
		return deny
	}
	if r.Action == "retire" && c.Function != "C_DestroyObject" {
		return deny
	}
	if r.Action != "register" && r.Action != "reserve" && r.Action != "query" && r.Action != "retire" {
		return deny
	}
	// Verify/flush the original signed stream before trusting the local journal.
	if s.AuditIntegrity()["integrity"] != "verified" {
		deny.ReasonCode = 3
		return deny
	}
	keys, e := s.readStatefulKeys()
	if e != nil {
		deny.ReasonCode = 4
		return deny
	}
	key := keys[r.ID]
	fn := ""
	mechanism := uint64(0)
	index := uint64(0)
	if r.Action == "register" {
		capacity := uint64(32)
		if r.Algorithm == "XMSS" {
			capacity = 1024
		}
		if key != nil || statefulMechanism(r.Algorithm, true) == 0 || r.Capacity != capacity {
			deny.ReasonCode = 5
			return deny
		}
		fn = statefulPrefix + "register:" + r.ID + ":" + r.Algorithm
		mechanism = c.Mechanism
		key = &StatefulKey{ID: r.ID, Token: r.Token, Algorithm: r.Algorithm, Capacity: capacity}
	} else {
		if key == nil || key.Token != r.Token || key.Algorithm != r.Algorithm || key.Capacity != r.Capacity {
			deny.ReasonCode = 5
			return deny
		}
		switch r.Action {
		case "reserve":
			if key.Retired || key.Next >= key.Capacity {
				return statefulReply{RV: 0x203}
			} // CKR_KEY_EXHAUSTED
			index = key.Next
			fn = fmt.Sprintf("%sreserve:%s:%d", statefulPrefix, r.ID, index)
			mechanism = c.Mechanism
		case "retire":
			fn = statefulPrefix + "retire:" + r.ID + ":" + key.Algorithm
		case "query":
			remaining := key.Capacity - key.Next
			if key.Retired {
				remaining = 0
			}
			return statefulReply{Index: key.Next, Remaining: remaining}
		}
	}
	// Intent commits and receives a witness ACK before any index is returned.
	// If either completion/ACK is lost, this pending intent remains permanently spent.
	id, e := s.Intent(statefulActor, fn, r.Token, mechanism)
	if e != nil {
		deny.ReasonCode = 6
		return deny
	}
	executed := false
	if s.CompleteExecution(id, "completed", 0, "index authority metadata; no cryptography", &executed) != nil {
		deny.ReasonCode = 7
		return deny
	}
	remaining := key.Capacity - key.Next
	if r.Action == "reserve" {
		remaining--
	}
	return statefulReply{Index: index, Remaining: remaining}
}

func (s *Store) ServeStateful(path string) (net.Listener, error) {
	if !s.stateful {
		return nil, errors.New("stateful profile not enabled")
	}
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return nil, e
	}
	if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	listener, e := net.Listen("unix", path)
	if e != nil {
		return nil, e
	}
	if e = os.Chmod(path, 0600); e != nil {
		listener.Close()
		return nil, e
	}
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				raw, e := bufio.NewReader(io.LimitReader(conn, 4097)).ReadBytes('\n')
				if e != nil || len(raw) > 4096 {
					return
				}
				var r statefulRequest
				if uniqueJSON(raw) != nil || auditlog.Decode(bytes.NewReader(raw), &r) != nil || !trustedPeer(conn, r.PID) {
					return
				}
				_ = json.NewEncoder(conn).Encode(s.statefulOperation(r))
			}()
		}
	}()
	return listener, nil
}
