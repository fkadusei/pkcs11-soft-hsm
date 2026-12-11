package control

import (
	"bufio"
	"encoding/json"
	"fmt"
	"github.com/miekg/pkcs11"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type Call struct {
	Function            string `json:"function"`
	Token               string `json:"token"`
	PID                 int    `json:"pid"`
	Session             uint64 `json:"session"`
	Mechanism           uint64 `json:"mechanism"`
	HasMechanism        bool   `json:"has_mechanism"`
	UserType            int    `json:"user_type"`
	Caller              string `json:"caller"`
	Partition           string `json:"partition"`
	Application         string `json:"application"`
	Admission           string `json:"admission"`
	Principal           string `json:"principal"`
	PrincipalRole       string `json:"principal_role"`
	PrincipalHash       string `json:"principal_hash"`
	PrincipalGeneration int64  `json:"principal_generation"`
	KeyPolicy           string `json:"key_policy"`
	ObjectRef           string `json:"object_ref"`
	ObjectClass         uint64 `json:"object_class"`
	ObjectError         uint64 `json:"object_error"`
	KeyEpoch            string `json:"key_epoch"`
	ProvisionID         string `json:"provision_id"`
	ProvisionNonce      string `json:"provision_nonce"`
}
type Reply struct {
	StatefulLease    string   `json:"stateful_lease,omitempty"`
	KeyEpoch         string   `json:"key_epoch,omitempty"`
	RV               uint64   `json:"rv"`
	AllowExtractable bool     `json:"allow_extractable"`
	AllowImport      bool     `json:"allow_import"`
	Mechanisms       []uint64 `json:"mechanisms"`
	Locked           bool     `json:"locked"`
}
type Result struct {
	RV       uint64 `json:"rv"`
	Extra    uint64 `json:"extra"`
	Executed *bool  `json:"executed,omitempty"`
}

func (s *Store) ServePolicy(path string) (net.Listener, error) {
	if err := os.MkdirAll(strings.TrimSuffix(path, "/policy.sock"), 0700); err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go s.policyConnection(c)
		}
	}()
	return listener, nil
}

func (s *Store) decide(c Call) (uint64, string) {
	if s.partition != nil && !s.partition.authorize(c) {
		return pkcs11.CKR_ACTION_PROHIBITED, "application admission denied"
	}
	if rv, reason, _ := s.keyDecision(c); rv != 0 {
		return rv, reason
	}
	if s.quiesced {
		return pkcs11.CKR_DEVICE_ERROR, "maintenance barrier"
	}
	if s.Faults.AuditUnavailable {
		return pkcs11.CKR_DEVICE_ERROR, "audit outage exercise"
	}
	if !strings.HasPrefix(c.Function, "C_") || len(c.Function) > 64 || c.PID <= 0 || len(c.Token) > 32 {
		return pkcs11.CKR_ARGUMENTS_BAD, "invalid metadata"
	}
	if c.Caller != "application" && c.Caller != "management" {
		return pkcs11.CKR_ACTION_PROHIBITED, "unknown caller"
	}
	cleanup := c.Function == "C_Finalize" || c.Function == "C_CloseSession" || c.Function == "C_CloseAllSessions" || c.Function == "C_Logout"
	if s.Faults.Unavailable && !cleanup {
		return pkcs11.CKR_DEVICE_REMOVED, "token-unavailable exercise"
	}
	if c.HasMechanism {
		found := false
		for _, m := range s.Policy.Mechanisms {
			found = found || c.Mechanism == m
		}
		if !found {
			return pkcs11.CKR_MECHANISM_INVALID, "mechanism disallowed"
		}
	}
	if c.Caller == "application" && (c.Function == "C_InitToken" || c.Function == "C_InitPIN" || c.Function == "C_Login" && c.UserType == int(pkcs11.CKU_SO)) {
		return pkcs11.CKR_ACTION_PROHIBITED, "SO administration requires management authority"
	}
	if c.Function == "C_Login" || c.Function == "C_SetPIN" {
		var failures int
		err := s.DB.QueryRow("SELECT failures FROM lockouts WHERE token=? AND user_type=?", c.Token, c.UserType).Scan(&failures)
		if err != nil && err.Error() != "sql: no rows in result set" {
			return pkcs11.CKR_DEVICE_ERROR, "lockout store unavailable"
		}
		if failures >= s.Policy.PINLimit {
			return pkcs11.CKR_PIN_LOCKED, "persistent PIN lockout"
		}
	}
	if s.stateful && c.Function == "C_InitToken" {
		keys, e := s.readStatefulKeys()
		if e != nil {
			return pkcs11.CKR_DEVICE_ERROR, "stateful metadata unavailable"
		}
		for _, key := range keys {
			if key.Token == c.Token {
				return pkcs11.CKR_ACTION_PROHIBITED, "provision a new token instead of reinitializing stateful key storage"
			}
		}
	}
	if c.Function == "C_OpenSession" && s.Faults.SessionLimit > 0 {
		n := s.pendingOpen
		for _, sessions := range s.sessions {
			n += len(sessions)
		}
		if n >= s.Faults.SessionLimit {
			return pkcs11.CKR_SESSION_COUNT, "session-limit exercise"
		}
	}
	return pkcs11.CKR_OK, ""
}
func (s *Store) policyConnection(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	reader := bufio.NewReaderSize(conn, 8192)
	line, err := reader.ReadString('\n')
	if err != nil || len(line) > 4096 {
		return
	}
	var c Call
	if json.Unmarshal([]byte(line), &c) != nil {
		return
	}
	if !trustedPeer(conn, c.PID) {
		_ = json.NewEncoder(conn).Encode(Reply{RV: pkcs11.CKR_ACTION_PROHIBITED})
		return
	}
	if c.Function == "C_Login" || c.Function == "C_SetPIN" {
		s.loginMu.Lock()
		defer s.loginMu.Unlock()
	}
	s.mu.Lock()
	s.reapSessionsLocked()

	rv, reason := s.decide(c)
	actor := c.Caller + ":" + strconv.Itoa(c.PID)
	if s.partition != nil {
		if !s.partition.authorize(c) {
			actor = "partition:" + s.partition.ID + ":unverified"
		} else {
			actor = s.partition.actor(c)
		}
	}
	id, auditErr := s.Intent(actor, c.Function, c.Token, c.Mechanism)
	deferredWitness := false
	if auditErr != nil && s.auditClient != nil && auditCleanup(c.Function) {
		id, auditErr = s.witnessedIntentMode(actor, c.Function, c.Token, c.Mechanism, true)
		deferredWitness = auditErr == nil
	}
	finish := func(id int64, status string, rv uint64, reason string, executed *bool) error {
		if deferredWitness {
			return s.witnessedCompletionMode(id, status, rv, reason, executed, true)
		}
		return s.CompleteExecution(id, status, rv, reason, executed)
	}
	if auditErr == nil {
		auditErr = s.keyAudit(id, c)
	}
	if auditErr != nil {
		rv = pkcs11.CKR_DEVICE_ERROR
		reason = "audit intent unavailable"
	}
	initialKeyEpoch := s.keyEpoch(c)
	reply := Reply{KeyEpoch: initialKeyEpoch, RV: rv, AllowExtractable: s.Policy.AllowExtractable, AllowImport: s.Policy.AllowImport, Mechanisms: s.p2FunctionMechanisms(c, append([]uint64(nil), s.Policy.Mechanisms...))}
	if rv == 0 {
		grant, e := s.statefulGrant(c)
		if e != nil {
			rv = pkcs11.CKR_DEVICE_ERROR
			reply.RV = rv
			reason = "stateful lease unavailable"
		} else {
			reply.StatefulLease = grant
		}
	}
	if c.Function == "C_GetTokenInfo" {
		var n int
		if s.DB.QueryRow("SELECT failures FROM lockouts WHERE token=? AND user_type=1", c.Token).Scan(&n) == nil {
			reply.Locked = n >= s.Policy.PINLimit
		}
	}
	delay := s.Faults.LatencyMS
	if rv != 0 {
		if auditErr == nil {
			_ = finish(id, "denied", rv, reason, nil)
		}
		s.mu.Unlock()
		_ = json.NewEncoder(conn).Encode(reply)
		return
	}
	s.active++
	if c.Function == "C_OpenSession" {
		s.pendingOpen++
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active--
		delete(s.statefulGrants, reply.StatefulLease)
		if c.Function == "C_OpenSession" {
			s.pendingOpen--
		}
		s.mu.Unlock()
	}()
	if delay > 0 {
		time.Sleep(time.Duration(delay) * time.Millisecond)
	}
	// Recheck after injected latency: revocation must not turn a delayed lease into permission.
	keyRV, _, currentKeyEpoch := s.keyDecision(c)
	if keyRV != 0 || currentKeyEpoch != initialKeyEpoch || s.partition != nil && !s.partition.authorize(c) {
		_ = finish(id, "denied", pkcs11.CKR_ACTION_PROHIBITED, "application authority lost before execution", nil)
		_ = json.NewEncoder(conn).Encode(Reply{RV: pkcs11.CKR_ACTION_PROHIBITED})
		return
	}
	if json.NewEncoder(conn).Encode(reply) != nil {
		_ = finish(id, "unresolved", 0, "gateway disconnected before execution result", nil)
		return
	}
	line, err = reader.ReadString('\n')
	if err != nil || len(line) > 4096 {
		_ = finish(id, "unresolved", 0, "gateway disconnected before completion", nil)
		return
	}
	var result Result
	if json.Unmarshal([]byte(line), &result) != nil {
		_ = finish(id, "unresolved", 0, "invalid completion", nil)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.Function == "C_Login" || c.Function == "C_SetPIN" {
		if result.RV == pkcs11.CKR_PIN_INCORRECT {
			_, err = s.DB.Exec("INSERT INTO lockouts(token,user_type,failures) VALUES(?,?,1) ON CONFLICT(token,user_type) DO UPDATE SET failures=failures+1", c.Token, c.UserType)
		}
		if result.RV == 0 {
			_, err = s.DB.Exec("DELETE FROM lockouts WHERE token=? AND user_type=?", c.Token, c.UserType)
		}
	}
	if result.RV == 0 {
		switch c.Function {
		case "C_OpenSession":
			if s.sessions[c.PID] == nil {
				s.sessions[c.PID] = map[uint64]string{}
			}
			s.sessions[c.PID][result.Extra] = c.Token
			if s.sessionBirth == nil {
				s.sessionBirth = map[int]uint64{}
			}
			if info, ok := processInfo(c.PID); ok {
				s.sessionBirth[c.PID] = info.Started
			}
		case "C_CloseSession":
			delete(s.sessions[c.PID], c.Session)
		case "C_CloseAllSessions":
			for h, token := range s.sessions[c.PID] {
				if token == c.Token {
					delete(s.sessions[c.PID], h)
				}
			}
		case "C_Finalize":
			delete(s.sessions, c.PID)
			delete(s.sessionBirth, c.PID)
		}
	}
	keyRV, _, currentKeyEpoch = s.keyDecision(c)
	authorityLost := keyRV != 0 || currentKeyEpoch != initialKeyEpoch || s.partition != nil && !s.partition.authorize(c)
	completionReason := ""
	if authorityLost {
		completionReason = "application authority lost during execution; result withheld; inspect actual outcome"
	}
	if err == nil {
		err = finish(id, "completed", result.RV, completionReason, result.Executed)
	}
	if err != nil {
		_ = json.NewEncoder(conn).Encode(Reply{RV: pkcs11.CKR_DEVICE_ERROR})
		return
	}
	if authorityLost {
		_ = json.NewEncoder(conn).Encode(Reply{RV: pkcs11.CKR_ACTION_PROHIBITED})
		return
	}
	_ = json.NewEncoder(conn).Encode(Reply{RV: 0})
}
func (s *Store) Barrier(fn func() error) error {
	s.mu.Lock()
	if s.quiesced {
		s.mu.Unlock()
		return fmt.Errorf("maintenance already in progress")
	}
	s.quiesced = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.quiesced = false; s.mu.Unlock() }()
	until := time.Now().Add(20 * time.Second)
	for {
		s.mu.Lock()
		active := s.active
		s.mu.Unlock()
		if active == 0 {
			break
		}
		if time.Now().After(until) {
			return fmt.Errorf("active calls did not drain")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fn()
}
