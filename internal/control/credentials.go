package control

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const defaultCredentialTTL int64 = 90 * 24 * 60 * 60
const maxCredentialTTL int64 = 365 * 24 * 60 * 60
const activationWindow int64 = 15 * 60

type CredentialMetadata struct {
	Name        string `json:"name"`
	Role        string `json:"role"`
	Generation  int64  `json:"generation"`
	CreatedAt   int64  `json:"created_at"`
	ActivatedAt *int64 `json:"activated_at"`
	ExpiresAt   *int64 `json:"expires_at"`
	RevokedAt   *int64 `json:"revoked_at"`
	Bootstrap   bool   `json:"bootstrap"`
	Status      string `json:"status"`
}
type CredentialIssue struct {
	ID         string `json:"issue_id"`
	Name       string `json:"name"`
	Role       string `json:"role"`
	Credential string `json:"credential"`
	ActivateBy int64  `json:"activate_by"`
	Lifetime   int64  `json:"ttl_seconds"`
	Kind       string `json:"kind"`
}

func validRole(role string) bool {
	switch role {
	case "administrator", "security-officer", "operator", "auditor":
		return true
	}
	return false
}
func lifetime(ttl int64) (int64, error) {
	if ttl == 0 {
		return defaultCredentialTTL, nil
	}
	if ttl < 1 || ttl > maxCredentialTTL {
		return 0, errors.New("ttl_seconds must be 1..31536000; zero selects 90 days")
	}
	return ttl, nil
}
func (s *Store) migrateCredentials() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS identity_lifecycle(name TEXT PRIMARY KEY REFERENCES identities(name) ON DELETE CASCADE,generation INTEGER NOT NULL DEFAULT 1,created_at INTEGER NOT NULL,activated_at INTEGER,expires_at INTEGER,revoked_at INTEGER,bootstrap INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS credential_issues(id TEXT PRIMARY KEY,name TEXT NOT NULL REFERENCES identities(name) ON DELETE CASCADE,base_generation INTEGER NOT NULL,hash TEXT UNIQUE NOT NULL,created_at INTEGER NOT NULL,activate_by INTEGER NOT NULL,ttl_seconds INTEGER NOT NULL,kind TEXT NOT NULL,activated_at INTEGER);
 CREATE TABLE IF NOT EXISTS cookie_generations(hash TEXT PRIMARY KEY REFERENCES cookies(hash) ON DELETE CASCADE,generation INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS credential_issues_name ON credential_issues(name);`)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	// Migration grants no new expiry/permissions and never overwrites lifecycle state.
	_, err = s.DB.Exec("INSERT OR IGNORE INTO identity_lifecycle(name,generation,created_at,activated_at,bootstrap) SELECT name,1,?,?,CASE WHEN name='admin' AND role='administrator' THEN 1 ELSE 0 END FROM identities", now, now)
	return err
}
func (s *Store) CredentialMetadata(name string) (CredentialMetadata, error) {
	var m CredentialMetadata
	var activated, expires, revoked sql.NullInt64
	e := s.DB.QueryRow(`SELECT i.name,i.role,COALESCE(l.generation,1),COALESCE(l.created_at,0),l.activated_at,l.expires_at,l.revoked_at,COALESCE(l.bootstrap,0) FROM identities i LEFT JOIN identity_lifecycle l ON l.name=i.name WHERE i.name=?`, name).Scan(&m.Name, &m.Role, &m.Generation, &m.CreatedAt, &activated, &expires, &revoked, &m.Bootstrap)
	if e != nil {
		return m, e
	}
	if activated.Valid {
		v := activated.Int64
		m.ActivatedAt = &v
	}
	if expires.Valid {
		v := expires.Int64
		m.ExpiresAt = &v
	}
	if revoked.Valid {
		v := revoked.Int64
		m.RevokedAt = &v
	}
	switch {
	case revoked.Valid:
		m.Status = "revoked"
	case expires.Valid && expires.Int64 <= time.Now().Unix():
		m.Status = "expired"
	case !activated.Valid && m.CreatedAt != 0:
		m.Status = "pending activation"
	case !expires.Valid:
		m.Status = "legacy (no expiry)"
	default:
		m.Status = "active"
	}
	return m, nil
}
func (s *Store) IssueCredential(name, role string, ttl int64, kind string) (CredentialIssue, error) {
	var out CredentialIssue
	ttl, e := lifetime(ttl)
	if e != nil {
		return out, e
	}
	if !identifier.MatchString(name) {
		return out, errors.New("invalid identity name")
	}
	if kind != "onboard" && kind != "rotate" && kind != "recover" {
		return out, errors.New("invalid credential operation")
	}
	secret, e := RandomSecret()
	if e != nil {
		return out, e
	}
	id, e := RandomSecret()
	if e != nil {
		return out, e
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	generation := int64(1)
	if kind == "onboard" {
		if !validRole(role) {
			return out, errors.New("invalid management role")
		}
		// Inactive placeholder hash is never issued to a caller.
		placeholder, e := RandomSecret()
		if e != nil {
			return out, e
		}
		if _, e = tx.Exec("INSERT INTO identities(name,role,hash) VALUES(?,?,?)", name, role, Hash(placeholder)); e != nil {
			return out, errors.New("identity already exists or store unavailable")
		}
		if _, e = tx.Exec("INSERT INTO identity_lifecycle(name,generation,created_at) VALUES(?,1,?)", name, now); e != nil {
			return out, e
		}
	} else {
		if e = tx.QueryRow("SELECT i.role,COALESCE(l.generation,1) FROM identities i LEFT JOIN identity_lifecycle l ON i.name=l.name WHERE i.name=?", name).Scan(&role, &generation); e != nil {
			return out, errors.New("identity not found")
		}
		// Legacy fixtures/installations have no metadata until their first lifecycle action.
		if _, e = tx.Exec("INSERT OR IGNORE INTO identity_lifecycle(name,generation,created_at,activated_at) VALUES(?,1,?,?)", name, now, now); e != nil {
			return out, e
		}
	}
	if _, e = tx.Exec("INSERT INTO credential_issues(id,name,base_generation,hash,created_at,activate_by,ttl_seconds,kind) VALUES(?,?,?,?,?,?,?,?)", id, name, generation, Hash(secret), now, now+activationWindow, ttl, kind); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return CredentialIssue{ID: id, Name: name, Role: role, Credential: secret, ActivateBy: now + activationWindow, Lifetime: ttl, Kind: kind}, nil
}
func (s *Store) ActivateCredential(id, secret string) (CredentialMetadata, error) {
	var empty CredentialMetadata
	tx, e := s.DB.Begin()
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	var name, hash, current string
	var base, deadline, ttl, generation int64
	var activated sql.NullInt64
	e = tx.QueryRow("SELECT name,hash,base_generation,activate_by,ttl_seconds,activated_at FROM credential_issues WHERE id=?", id).Scan(&name, &hash, &base, &deadline, &ttl, &activated)
	if e != nil || subtle.ConstantTimeCompare([]byte(hash), []byte(Hash(secret))) != 1 {
		return empty, errors.New("invalid credential activation proof")
	}
	if e = tx.QueryRow("SELECT i.hash,l.generation FROM identities i JOIN identity_lifecycle l ON i.name=l.name WHERE i.name=?", name).Scan(&current, &generation); e != nil {
		return empty, e
	}
	if activated.Valid {
		if current != hash || generation != base+1 {
			return empty, errors.New("credential issue has been superseded")
		}
		tx.Rollback()
		return s.CredentialMetadata(name)
	}
	now := time.Now().Unix()
	if now >= deadline || generation != base {
		return empty, errors.New("credential issue expired or was superseded")
	}
	if _, e = tx.Exec("UPDATE identities SET hash=? WHERE name=?", hash, name); e != nil {
		return empty, e
	}
	if _, e = tx.Exec("UPDATE identity_lifecycle SET generation=generation+1,activated_at=?,expires_at=?,revoked_at=NULL WHERE name=?", now, now+ttl, name); e != nil {
		return empty, e
	}
	if _, e = tx.Exec("UPDATE credential_issues SET activated_at=? WHERE id=?", now, id); e != nil {
		return empty, e
	}
	if _, e = tx.Exec("DELETE FROM cookies WHERE name=?", name); e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return s.CredentialMetadata(name)
}
func (s *Store) RevokeCredential(name, actor string) error {
	if name == actor {
		return errors.New("use rotation for your own credential; self-revocation is refused")
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	result, e := tx.Exec("UPDATE identity_lifecycle SET revoked_at=?,generation=generation+1 WHERE name=?", now, name)
	if e != nil {
		return e
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return errors.New("identity not found")
	}
	if _, e = tx.Exec("DELETE FROM cookies WHERE name=?", name); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) CreateIdentity(name, role string, ttl int64) (string, error) {
	if !identifier.MatchString(name) || !validRole(role) {
		return "", errors.New("invalid identity name or role")
	}
	ttl, e := lifetime(ttl)
	if e != nil {
		return "", e
	}
	secret, e := RandomSecret()
	if e != nil {
		return "", e
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if _, e = tx.Exec("INSERT INTO identities(name,role,hash) VALUES(?,?,?)", name, role, Hash(secret)); e != nil {
		return "", errors.New("identity already exists or store unavailable")
	}
	if _, e = tx.Exec("INSERT INTO identity_lifecycle(name,generation,created_at,activated_at,expires_at) VALUES(?,1,?,?,?)", name, now, now, now+ttl); e != nil {
		return "", e
	}
	if e = tx.Commit(); e != nil {
		return "", e
	}
	return secret, nil
}
func (s *Store) NewSession(p Principal) (string, int, error) {
	secret, e := RandomSecret()
	if e != nil {
		return "", 0, e
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return "", 0, e
	}
	defer tx.Rollback()
	var generation int64
	var expiry sql.NullInt64
	var hash string
	if e = tx.QueryRow("SELECT i.hash,COALESCE(l.generation,1),l.expires_at FROM identities i LEFT JOIN identity_lifecycle l ON i.name=l.name WHERE i.name=?", p.Name).Scan(&hash, &generation, &expiry); e != nil {
		return "", 0, e
	}
	// Bind the cookie to the exact credential state authenticated by the caller.
	if hash != p.hash || generation != p.generation {
		return "", 0, errors.New("credential changed during login")
	}
	now := time.Now().Unix()
	expires := now + 1800
	if expiry.Valid && expiry.Int64 < expires {
		expires = expiry.Int64
	}
	if expires <= now {
		return "", 0, errors.New("credential expired")
	}
	if _, e = tx.Exec("INSERT INTO cookies(hash,name,expires) VALUES(?,?,?)", Hash(secret), p.Name, expires); e != nil {
		return "", 0, e
	}
	if _, e = tx.Exec("INSERT INTO cookie_generations(hash,generation) VALUES(?,?)", Hash(secret), generation); e != nil {
		return "", 0, e
	}
	if e = tx.Commit(); e != nil {
		return "", 0, e
	}
	return secret, int(expires - now), nil
}
func (s *Store) CompleteOnboarding(actor Principal, retire bool) error {
	meta, e := s.CredentialMetadata(actor.Name)
	if e != nil {
		return e
	}
	if actor.Role != "administrator" || meta.Bootstrap || meta.Status != "active" {
		return errors.New("complete setup using an activated, expiring non-bootstrap administrator credential")
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var currentHash string
	var active int
	if e = tx.QueryRow(`SELECT i.hash, count(*) FROM identities i JOIN identity_lifecycle l ON l.name=i.name WHERE i.name=? AND i.role='administrator' AND l.generation=? AND l.revoked_at IS NULL AND l.activated_at IS NOT NULL AND l.expires_at>? AND l.bootstrap=0`, actor.Name, actor.generation, time.Now().Unix()).Scan(&currentHash, &active); e != nil || active != 1 || currentHash != actor.hash {
		return errors.New("administrator credential changed or expired")
	}
	if retire {
		if _, e = tx.Exec("DELETE FROM cookies WHERE name IN (SELECT name FROM identity_lifecycle WHERE bootstrap=1)"); e != nil {
			return e
		}
		if _, e = tx.Exec("UPDATE identity_lifecycle SET revoked_at=?,generation=generation+1 WHERE bootstrap=1", time.Now().Unix()); e != nil {
			return e
		}
	}
	var remaining int
	if e = tx.QueryRow("SELECT count(*) FROM identity_lifecycle WHERE bootstrap=1 AND revoked_at IS NULL").Scan(&remaining); e != nil {
		return e
	}
	raw := fmt.Sprintf(`{"completed_at":%d,"owner":%q,"bootstrap_retired":%t}`, time.Now().Unix(), actor.Name, remaining == 0)
	if _, e = tx.Exec("INSERT INTO settings(name,value) VALUES('onboarding',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", raw); e != nil {
		return e
	}
	return tx.Commit()
}
