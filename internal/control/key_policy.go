package control

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/pkcs11"
)

const keyPolicyMode = "sign-only-v1"
const keyPolicySchema = `CREATE TABLE IF NOT EXISTS logical_keys(id TEXT PRIMARY KEY,token TEXT NOT NULL,owner TEXT NOT NULL,owner_id TEXT NOT NULL,algorithm TEXT NOT NULL,object_id TEXT NOT NULL DEFAULT '',label TEXT NOT NULL,state TEXT NOT NULL,version INTEGER NOT NULL,public_ref TEXT UNIQUE,private_ref TEXT UNIQUE,fingerprint TEXT,provision_hash TEXT NOT NULL,provision_actor TEXT NOT NULL,created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS key_sign_grants(key_id TEXT NOT NULL REFERENCES logical_keys(id),application TEXT NOT NULL,subject TEXT NOT NULL,subject_id TEXT NOT NULL,generation INTEGER NOT NULL,expires INTEGER NOT NULL,revoked_at INTEGER,member_generation INTEGER NOT NULL,assignment_generation INTEGER NOT NULL,credential_generation INTEGER NOT NULL,PRIMARY KEY(key_id,application));
CREATE TABLE IF NOT EXISTS key_operation_audit(audit_id INTEGER PRIMARY KEY REFERENCES audit(id),key_id TEXT NOT NULL,epoch TEXT NOT NULL);`

type LogicalKey struct {
	ID                             string `json:"id"`
	Token                          string `json:"token"`
	Owner                          string `json:"owner"`
	Algorithm                      string `json:"algorithm"`
	ObjectID                       string `json:"object_id"`
	Label                          string `json:"label"`
	State                          string `json:"state"`
	Version                        int64  `json:"version"`
	Fingerprint                    string `json:"public_fingerprint"`
	CreatedAt                      int64  `json:"created_at"`
	ownerID, publicRef, privateRef string
	CanManage                      bool `json:"can_manage"`
}
type KeySignGrant struct {
	KeyID       string `json:"key_id"`
	Application string `json:"application"`
	Subject     string `json:"subject"`
	Generation  int64  `json:"generation"`
	ExpiresAt   int64  `json:"expires_at"`
	RevokedAt   *int64 `json:"revoked_at"`
	State       string `json:"state"`
}

func (s *Store) EnableKeyPolicy(tokenDir string) error {
	var mode string
	err := s.DB.QueryRow("SELECT value FROM settings WHERE name='key_policy'").Scan(&mode)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if mode != "" && mode != keyPolicyMode {
		return errors.New("incompatible persistent key-policy mode")
	}
	if s.auditClient != nil && mode != keyPolicyMode {
		return errors.New("witnessed P2 requires its reviewed offline enrollment before runtime admission")
	}
	if mode == "" {
		empty := true
		err = filepath.WalkDir(tokenDir, func(path string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if !d.IsDir() {
				empty = false
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !empty {
			return errors.New("P2 requires a fresh empty engine store; existing-key enrollment is not supported")
		}
	}
	if _, err = s.DB.Exec(keyPolicySchema); err != nil {
		return err
	}
	if _, err = s.DB.Exec("INSERT OR IGNORE INTO settings(name,value) VALUES('key_policy',?)", keyPolicyMode); err != nil {
		return err
	}
	s.keyPolicy = true
	return nil
}
func (s *Store) logicalKey(where string, args ...any) (LogicalKey, error) {
	var k LogicalKey
	var pub, priv, fp sql.NullString
	err := s.DB.QueryRow("SELECT id,token,owner,owner_id,algorithm,object_id,label,state,version,public_ref,private_ref,fingerprint,created_at FROM logical_keys WHERE "+where, args...).Scan(&k.ID, &k.Token, &k.Owner, &k.ownerID, &k.Algorithm, &k.ObjectID, &k.Label, &k.State, &k.Version, &pub, &priv, &fp, &k.CreatedAt)
	k.publicRef = pub.String
	k.privateRef = priv.String
	k.Fingerprint = fp.String
	return k, err
}
func (s *Store) keyOwner(p Principal, k LogicalKey) bool {
	if p.Role == "administrator" {
		return true
	}
	var id string
	return s.DB.QueryRow("SELECT id FROM partition_identity_ids WHERE name=?", p.Name).Scan(&id) == nil && id == k.ownerID && p.Name == k.Owner
}
func (s *Store) keyGrant(k LogicalKey, app string) (KeySignGrant, string, bool) {
	var g KeySignGrant
	var subjectID string
	var revoked sql.NullInt64
	var member, assignment, credential int64
	err := s.DB.QueryRow("SELECT key_id,application,subject,subject_id,generation,expires,revoked_at,member_generation,assignment_generation,credential_generation FROM key_sign_grants WHERE key_id=? AND application=?", k.ID, app).Scan(&g.KeyID, &g.Application, &g.Subject, &subjectID, &g.Generation, &g.ExpiresAt, &revoked, &member, &assignment, &credential)
	if revoked.Valid {
		v := revoked.Int64
		g.RevokedAt = &v
	}
	g.State = leaseState(g.ExpiresAt, g.RevokedAt, time.Now().Unix())
	if err != nil || g.State != "active" {
		return g, "", false
	}
	if k.State != "active" {
		g.State = "key-" + k.State
		return g, "", false
	}
	runtime := s.partition
	runtime.mu.Lock()
	binding, err := runtime.bindingLocked(app)
	runtime.mu.Unlock()
	var currentID string
	if err != nil || s.DB.QueryRow("SELECT id FROM partition_identity_ids WHERE name=?", binding.Owner).Scan(&currentID) != nil || currentID != subjectID || binding.Owner != g.Subject || member != binding.Member || assignment != binding.Assignment || credential != binding.Credential {
		g.State = "authority-invalidated"
		return g, "", false
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d:%s:%d:%d:%d", k.ID, k.Version, g.Generation, subjectID, member, assignment, credential)))
	return g, hex.EncodeToString(sum[:]), true
}
func (s *Store) keyReadable(p Principal, k LogicalKey) bool {
	if p.Role == "administrator" || p.Role == "auditor" || s.keyOwner(p, k) {
		return true
	}
	rows, err := s.DB.Query("SELECT name FROM application_assignments WHERE owner=?", p.Name)
	if err != nil {
		return false
	}
	apps := []string{}
	for rows.Next() {
		var app string
		if rows.Scan(&app) != nil {
			rows.Close()
			return false
		}
		apps = append(apps, app)
	}
	rows.Close()
	for _, app := range apps {
		if _, _, valid := s.keyGrant(k, app); valid {
			return true
		}
	}
	return false
}
func (s *Store) logicalKeys(p Principal) ([]LogicalKey, error) {
	rows, err := s.DB.Query("SELECT id FROM logical_keys ORDER BY created_at,id")
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	out := []LogicalKey{}
	for _, id := range ids {
		k, err := s.logicalKey("id=?", id)
		if err != nil {
			return nil, err
		}
		if s.keyReadable(p, k) {
			k.CanManage = s.keyOwner(p, k)
			out = append(out, k)
		}
	}
	return out, nil
}
func (s *Store) beginLogicalKey(p Principal, token, owner, algorithm, label string) (LogicalKey, string, error) {
	var k LogicalKey
	if !identifier.MatchString(owner) || token == "" || len(token) > 32 || len(label) < 1 || len(label) > 128 || (algorithm != "RSA" && algorithm != "ML-DSA") {
		return k, "", errors.New("valid token, individual operating owner, label and RSA/ML-DSA algorithm required")
	}
	runtime := s.partition
	runtime.mu.Lock()
	m, err := runtime.memberLocked(owner)
	runtime.mu.Unlock()
	if err != nil || m.State != "active" || !can(m.Role, "operate") {
		return k, "", errors.New("active operating owner required")
	}
	var ownerID string
	var bootstrap bool
	if err = s.DB.QueryRow("SELECT u.id,l.bootstrap FROM partition_identity_ids u JOIN identity_lifecycle l ON l.name=u.name WHERE u.name=? AND l.revoked_at IS NULL AND l.activated_at IS NOT NULL AND (l.expires_at IS NULL OR l.expires_at>?)", owner, time.Now().Unix()).Scan(&ownerID, &bootstrap); err != nil || bootstrap {
		return k, "", errors.New("active individual owner credential required")
	}
	id, err := RandomSecret()
	if err != nil {
		return k, "", err
	}
	nonce, err := RandomSecret()
	if err != nil {
		return k, "", err
	}
	_, err = s.DB.Exec("INSERT INTO logical_keys(id,token,owner,owner_id,algorithm,label,state,version,provision_hash,provision_actor,created_at) VALUES(?,?,?,?,?,?,'pending',1,?,?,?)", id, token, owner, ownerID, algorithm, label, Hash(nonce), p.Name, time.Now().Unix())
	if err != nil {
		return k, "", err
	}
	k, err = s.logicalKey("id=?", id)
	return k, nonce, err
}
func (s *Store) activateLogicalKey(id string, data json.RawMessage) (LogicalKey, error) {
	var result struct {
		ObjectID    string `json:"id"`
		Public      string `json:"public_ref"`
		Private     string `json:"private_ref"`
		Fingerprint string `json:"fingerprint"`
	}
	if json.Unmarshal(data, &result) != nil || result.Public == result.Private || !validObjectRef(result.Public) || !validObjectRef(result.Private) || !digestString(result.Fingerprint) || len(result.ObjectID) != 32 {
		return LogicalKey{}, errors.New("invalid trusted key-generation result; pending key remains quarantined")
	}
	updated, err := s.DB.Exec("UPDATE logical_keys SET state='active',object_id=?,public_ref=?,private_ref=?,fingerprint=?,provision_hash='' WHERE id=? AND state='pending'", result.ObjectID, result.Public, result.Private, result.Fingerprint, id)
	if err != nil {
		return LogicalKey{}, err
	}
	if n, e := updated.RowsAffected(); e != nil || n != 1 {
		return LogicalKey{}, errors.New("key activation requires exactly one pending identity")
	}
	return s.logicalKey("id=?", id)
}
func validObjectRef(ref string) bool {
	raw, err := hex.DecodeString(ref)
	return err == nil && len(raw) > 0 && len(raw) <= 128
}
func (s *Store) grantKey(p Principal, id, app string, ttl int64) (KeySignGrant, error) {
	k, err := s.logicalKey("id=?", id)
	if err != nil || !s.keyOwner(p, k) || k.State != "active" {
		return KeySignGrant{}, errors.New("active owned logical key required")
	}
	if ttl < 1 || ttl > 86400 {
		return KeySignGrant{}, errors.New("sign grant lifetime must be 1..86400 seconds")
	}
	runtime := s.partition
	runtime.mu.Lock()
	binding, err := runtime.bindingLocked(app)
	runtime.mu.Unlock()
	if err != nil {
		return KeySignGrant{}, err
	}
	var subjectID string
	if s.DB.QueryRow("SELECT id FROM partition_identity_ids WHERE name=?", binding.Owner).Scan(&subjectID) != nil {
		return KeySignGrant{}, errors.New("subject identity unavailable")
	}
	_, err = s.DB.Exec("INSERT INTO key_sign_grants(key_id,application,subject,subject_id,generation,expires,revoked_at,member_generation,assignment_generation,credential_generation) VALUES(?,?,?,?,1,?,NULL,?,?,?) ON CONFLICT(key_id,application) DO UPDATE SET subject=excluded.subject,subject_id=excluded.subject_id,generation=generation+1,expires=excluded.expires,revoked_at=NULL,member_generation=excluded.member_generation,assignment_generation=excluded.assignment_generation,credential_generation=excluded.credential_generation", id, app, binding.Owner, subjectID, min(time.Now().Unix()+ttl, binding.Expires), binding.Member, binding.Assignment, binding.Credential)
	if err != nil {
		return KeySignGrant{}, err
	}
	g, _, _ := s.keyGrant(k, app)
	return g, nil
}
func (s *Store) revokeKey(p Principal, id, app string) error {
	k, err := s.logicalKey("id=?", id)
	if err != nil || !s.keyOwner(p, k) {
		return errors.New("owned logical key required")
	}
	_, err = s.DB.Exec("UPDATE key_sign_grants SET generation=generation+1,revoked_at=COALESCE(revoked_at,?) WHERE key_id=? AND application=?", time.Now().Unix(), id, app)
	return err
}
func (s *Store) keyDecision(c Call) (uint64, string, string) {
	if !s.keyPolicy {
		return 0, "", ""
	}
	if c.KeyPolicy != keyPolicyMode {
		return pkcs11.CKR_ACTION_PROHIBITED, "P2 provider mode required", ""
	}
	if c.ObjectError != 0 {
		return c.ObjectError, "invalid object context", ""
	}
	provisioning := false
	var pending LogicalKey
	if c.Caller == "management" && c.ProvisionID != "" && can(c.PrincipalRole, "security") {
		var actor, hash, state, token string
		if s.DB.QueryRow("SELECT provision_actor,provision_hash,state,token FROM logical_keys WHERE id=?", c.ProvisionID).Scan(&actor, &hash, &state, &token) == nil && state == "pending" && actor == c.Principal && Hash(c.ProvisionNonce) == hash && token == c.Token {
			pending, _ = s.logicalKey("id=?", c.ProvisionID)
			provisioning = true
		}
	}
	switch c.Function {
	case "C_Initialize", "C_Finalize", "C_GetInfo", "C_GetSlotList", "C_GetSlotInfo", "C_GetTokenInfo", "C_GetMechanismList", "C_OpenSession", "C_CloseSession", "C_CloseAllSessions", "C_GetSessionInfo", "C_Logout", "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal":
		return 0, "", ""
	case "C_GetMechanismInfo":
		if c.Caller == "application" && c.Mechanism != 0x40 && c.Mechanism != 0x1d {
			return pkcs11.CKR_MECHANISM_INVALID, "P2 signing mechanisms only", ""
		}
		return 0, "", ""
	case "C_Login":
		if c.UserType == int(pkcs11.CKU_SO) && !(c.Caller == "management" && can(c.PrincipalRole, "security")) {
			return pkcs11.CKR_ACTION_PROHIBITED, "SO requires management security authority", ""
		}
		return 0, "", ""
	case "C_InitToken":
		var count int
		err := s.DB.QueryRow("SELECT COUNT(*) FROM logical_keys WHERE token=?", c.Token).Scan(&count)
		if err != nil {
			return pkcs11.CKR_DEVICE_ERROR, "key registry unavailable", ""
		}
		if c.Caller != "management" || !can(c.PrincipalRole, "security") || count != 0 {
			return pkcs11.CKR_ACTION_PROHIBITED, "P2 token reset would bypass key policy", ""
		}
		return 0, "", ""
	case "C_InitPIN", "C_SetPIN":
		if c.Caller == "management" && can(c.PrincipalRole, "security") {
			return 0, "", ""
		}
		return pkcs11.CKR_ACTION_PROHIBITED, "P2 PIN administration requires security authority", ""
	case "C_GenerateKeyPair":
		if provisioning && ((pending.Algorithm == "RSA" && c.Mechanism == 0) || (pending.Algorithm == "ML-DSA" && c.Mechanism == 0x1c)) {
			return 0, "", ""
		}
		return pkcs11.CKR_ACTION_PROHIBITED, "only server-provisioned RSA/ML-DSA keys are admitted", ""
	}
	if c.Function == "C_GetAttributeValue" && provisioning {
		return 0, "", ""
	}
	key, err := s.logicalKey("token=? AND (public_ref=? OR private_ref=?)", c.Token, c.ObjectRef, c.ObjectRef)
	if err != nil || key.State != "active" {
		return pkcs11.CKR_ACTION_PROHIBITED, "unregistered or inactive object", ""
	}
	readable := false
	epoch := ""
	if c.Caller == "application" {
		_, epoch, readable = s.keyGrant(key, c.Application)
	} else if c.Caller == "management" {
		readable = s.keyReadable(Principal{Name: c.Principal, Role: c.PrincipalRole, hash: c.PrincipalHash, generation: c.PrincipalGeneration}, key)
	}
	switch c.Function {
	case "C_P2Discover", "C_GetAttributeValue", "C_GetObjectSize":
		if readable {
			return 0, "", epoch
		}
	case "C_SignInit", "C_Sign", "C_SignUpdate", "C_SignFinal":
		if c.Caller == "application" && readable && c.ObjectRef == key.privateRef && ((key.Algorithm == "RSA" && c.Mechanism == 0x40) || (key.Algorithm == "ML-DSA" && c.Mechanism == 0x1d)) {
			if c.Function != "C_SignInit" && c.KeyEpoch != epoch {
				return pkcs11.CKR_ACTION_PROHIBITED, "key grant changed after initialization", ""
			}
			return 0, "", epoch
		}
	}
	return pkcs11.CKR_ACTION_PROHIBITED, "operation is outside the P2 sign-only grant", ""
}
func (s *Store) keyEpoch(c Call) string { _, _, epoch := s.keyDecision(c); return epoch }
func (s *Store) keyAudit(id int64, c Call) error {
	if !s.keyPolicy {
		return nil
	}
	keyID := c.ProvisionID
	if keyID == "" && c.ObjectRef != "" {
		if k, err := s.logicalKey("token=? AND (public_ref=? OR private_ref=?)", c.Token, c.ObjectRef, c.ObjectRef); err == nil {
			keyID = k.ID
		}
	}
	if keyID == "" {
		return nil
	}
	// Unknown client selectors stay general denial events. Never persist arbitrary
	// path values as key identities or hide those events behind an invalid mapping.
	if _, err := s.logicalKey("id=?", keyID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	_, err := s.DB.Exec("INSERT INTO key_operation_audit VALUES(?,?,?)", id, keyID, c.KeyEpoch)
	return err
}
func (s *Store) p2FunctionMechanisms(c Call, mechanisms []uint64) []uint64 {
	if !s.keyPolicy || c.Caller != "application" {
		return mechanisms
	}
	out := []uint64{}
	for _, m := range mechanisms {
		if m == 0x40 || m == 0x1d {
			out = append(out, m)
		}
	}
	return out
}
func (s *Store) p2VisibleEvents(p Principal, events []Event) []Event {
	if !s.keyPolicy {
		return events
	}
	out := []Event{}
	for _, event := range events {
		var keyID string
		err := s.DB.QueryRow("SELECT key_id FROM key_operation_audit WHERE audit_id=?", event.ID).Scan(&keyID)
		if err == sql.ErrNoRows {
			out = append(out, event)
			continue
		}
		if err != nil {
			continue
		}
		key, err := s.logicalKey("id=?", keyID)
		if err == nil && s.keyReadable(p, key) {
			event.LogicalKeyID = keyID
			out = append(out, event)
		}
	}
	return out
}
func p2ModeFromDB(db *sql.DB) string {
	var mode string
	_ = db.QueryRow("SELECT value FROM settings WHERE name='key_policy'").Scan(&mode)
	return strings.TrimSpace(mode)
}

func (s *Store) keyGrants(p Principal, id string) ([]KeySignGrant, error) {
	key, err := s.logicalKey("id=?", id)
	if err != nil || !s.keyReadable(p, key) {
		return nil, errors.New("visible logical key required")
	}
	rows, err := s.DB.Query("SELECT application FROM key_sign_grants WHERE key_id=? ORDER BY application", id)
	if err != nil {
		return nil, err
	}
	apps := []string{}
	for rows.Next() {
		var app string
		if err = rows.Scan(&app); err != nil {
			rows.Close()
			return nil, err
		}
		apps = append(apps, app)
	}
	rows.Close()
	out := []KeySignGrant{}
	for _, app := range apps {
		grant, _, _ := s.keyGrant(key, app)
		out = append(out, grant)
	}
	return out, nil
}
