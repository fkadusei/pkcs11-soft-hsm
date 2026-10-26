package control

import (
	"database/sql"
	"errors"
	"time"
)

const membershipSchema = `CREATE TABLE IF NOT EXISTS partition_identity_ids(name TEXT PRIMARY KEY REFERENCES identities(name) ON DELETE CASCADE,id TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS application_custody(name TEXT PRIMARY KEY,owner TEXT NOT NULL,identity_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS partition_memberships(name TEXT PRIMARY KEY REFERENCES identities(name) ON DELETE CASCADE,generation INTEGER NOT NULL,expires INTEGER NOT NULL,revoked_at INTEGER);
CREATE TABLE IF NOT EXISTS application_assignments(name TEXT PRIMARY KEY,owner TEXT NOT NULL REFERENCES partition_memberships(name) ON DELETE CASCADE,generation INTEGER NOT NULL,expires INTEGER NOT NULL,revoked_at INTEGER);
CREATE TABLE IF NOT EXISTS application_lease_bindings(name TEXT PRIMARY KEY REFERENCES application_grants(name) ON DELETE CASCADE,owner TEXT NOT NULL REFERENCES identities(name) ON DELETE CASCADE,member_generation INTEGER NOT NULL,assignment_generation INTEGER NOT NULL,credential_generation INTEGER NOT NULL);`

type PartitionMember struct {
	Name       string `json:"name"`
	Role       string `json:"role"`
	Generation int64  `json:"generation"`
	ExpiresAt  int64  `json:"expires_at"`
	RevokedAt  *int64 `json:"revoked_at"`
	State      string `json:"state"`
}
type ApplicationAssignment struct {
	Name       string `json:"name"`
	Owner      string `json:"owner"`
	Generation int64  `json:"generation"`
	ExpiresAt  int64  `json:"expires_at"`
	RevokedAt  *int64 `json:"revoked_at"`
	State      string `json:"state"`
}
type leaseBinding struct {
	Owner                          string
	Member, Assignment, Credential int64
	Expires                        int64
}

func leaseState(expires int64, revoked *int64, now int64) string {
	if revoked != nil {
		return "revoked"
	}
	if expires <= now {
		return "expired"
	}
	return "active"
}
func (p *PartitionRuntime) memberLocked(name string) (PartitionMember, error) {
	var m PartitionMember
	var revoked sql.NullInt64
	err := p.store.DB.QueryRow("SELECT m.name,i.role,m.generation,m.expires,m.revoked_at FROM partition_memberships m JOIN identities i ON i.name=m.name WHERE m.name=?", name).Scan(&m.Name, &m.Role, &m.Generation, &m.ExpiresAt, &revoked)
	if revoked.Valid {
		v := revoked.Int64
		m.RevokedAt = &v
	}
	m.State = leaseState(m.ExpiresAt, m.RevokedAt, p.now().Unix())
	return m, err
}
func (p *PartitionRuntime) Member(name string) (PartitionMember, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.memberLocked(name)
}
func (p *PartitionRuntime) Members() ([]PartitionMember, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rows, err := p.store.DB.Query("SELECT m.name,i.role,m.generation,m.expires,m.revoked_at FROM partition_memberships m JOIN identities i ON i.name=m.name ORDER BY m.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PartitionMember{}
	for rows.Next() {
		var m PartitionMember
		var revoked sql.NullInt64
		if err = rows.Scan(&m.Name, &m.Role, &m.Generation, &m.ExpiresAt, &revoked); err != nil {
			return nil, err
		}
		if revoked.Valid {
			v := revoked.Int64
			m.RevokedAt = &v
		}
		m.State = leaseState(m.ExpiresAt, m.RevokedAt, p.now().Unix())
		out = append(out, m)
	}
	return out, rows.Err()
}
func (p *PartitionRuntime) stopOwnerLocked(name string) {
	for application, worker := range p.workers {
		if worker.grant.Owner == name {
			stopApplication(worker)
			delete(p.workers, application)
		}
	}
}
func (p *PartitionRuntime) SetMember(name string, ttl int64) (PartitionMember, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !identifier.MatchString(name) || ttl < 1 || ttl > 31536000 {
		return PartitionMember{}, errors.New("valid identity and membership lifetime 1..31536000 seconds required")
	}
	var role string
	if p.store.DB.QueryRow("SELECT role FROM identities WHERE name=?", name).Scan(&role) != nil || !validRole(role) {
		return PartitionMember{}, errors.New("existing valid identity required")
	}
	tx, err := p.store.DB.Begin()
	if err != nil {
		return PartitionMember{}, err
	}
	defer tx.Rollback()
	incarnation, err := RandomSecret()
	if err != nil {
		return PartitionMember{}, err
	}
	if _, err = tx.Exec("INSERT OR IGNORE INTO partition_identity_ids(name,id) VALUES(?,?)", name, incarnation); err != nil {
		return PartitionMember{}, err
	}
	if _, err = tx.Exec("INSERT INTO partition_memberships(name,generation,expires,revoked_at) VALUES(?,1,?,NULL) ON CONFLICT(name) DO UPDATE SET generation=generation+1,expires=excluded.expires,revoked_at=NULL", name, p.now().Unix()+ttl); err != nil {
		return PartitionMember{}, err
	}
	if _, err = tx.Exec("UPDATE application_grants SET state='revoked' WHERE name IN (SELECT name FROM application_lease_bindings WHERE owner=?)", name); err != nil {
		return PartitionMember{}, err
	}
	if err = tx.Commit(); err != nil {
		return PartitionMember{}, err
	}
	p.stopOwnerLocked(name)
	return p.memberLocked(name)
}
func (p *PartitionRuntime) RemoveMember(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	tx, err := p.store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("UPDATE partition_memberships SET generation=generation+1,revoked_at=COALESCE(revoked_at,?) WHERE name=?", p.now().Unix(), name)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return errors.New("membership not found")
	}
	if _, err = tx.Exec("UPDATE application_assignments SET generation=generation+1,revoked_at=COALESCE(revoked_at,?) WHERE owner=?", p.now().Unix(), name); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE application_grants SET state='revoked' WHERE name IN (SELECT name FROM application_lease_bindings WHERE owner=?)", name); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	p.stopOwnerLocked(name)
	return nil
}
func (p *PartitionRuntime) assignmentLocked(name string) (ApplicationAssignment, error) {
	var a ApplicationAssignment
	var revoked sql.NullInt64
	err := p.store.DB.QueryRow("SELECT name,owner,generation,expires,revoked_at FROM application_assignments WHERE name=?", name).Scan(&a.Name, &a.Owner, &a.Generation, &a.ExpiresAt, &revoked)
	if revoked.Valid {
		v := revoked.Int64
		a.RevokedAt = &v
	}
	a.State = leaseState(a.ExpiresAt, a.RevokedAt, p.now().Unix())
	return a, err
}
func (p *PartitionRuntime) Assign(name, owner string, ttl int64) (ApplicationAssignment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.allowed[name] || !identifier.MatchString(owner) || ttl < 1 || ttl > 31536000 {
		return ApplicationAssignment{}, errors.New("preprovisioned application, owner and lifetime 1..31536000 seconds required")
	}
	member, err := p.memberLocked(owner)
	if err != nil || member.State != "active" || !can(member.Role, "operate") {
		return ApplicationAssignment{}, errors.New("active operating member required; auditors cannot own native admission")
	}
	var bootstrap bool
	var revoked, activated, expires sql.NullInt64
	if p.store.DB.QueryRow("SELECT bootstrap,revoked_at,activated_at,expires_at FROM identity_lifecycle WHERE name=?", owner).Scan(&bootstrap, &revoked, &activated, &expires) != nil || bootstrap || revoked.Valid || !activated.Valid || expires.Valid && expires.Int64 <= p.now().Unix() {
		return ApplicationAssignment{}, errors.New("active individual credential required for application ownership")
	}
	tx, err := p.store.DB.Begin()
	if err != nil {
		return ApplicationAssignment{}, err
	}
	defer tx.Rollback()
	var identityID, custodyID string
	if err = tx.QueryRow("SELECT id FROM partition_identity_ids WHERE name=?", owner).Scan(&identityID); err != nil {
		return ApplicationAssignment{}, err
	}
	err = tx.QueryRow("SELECT identity_id FROM application_custody WHERE name=?", name).Scan(&custodyID)
	if err != nil && err != sql.ErrNoRows {
		return ApplicationAssignment{}, err
	}
	if err == nil && identityID != custodyID {
		return ApplicationAssignment{}, errors.New("endpoint custody belongs to another identity; withdraw old mounts and provision a new endpoint name")
	}
	if _, err = tx.Exec("INSERT OR IGNORE INTO application_custody(name,owner,identity_id) VALUES(?,?,?)", name, owner, identityID); err != nil {
		return ApplicationAssignment{}, err
	}
	if _, err = tx.Exec("INSERT INTO application_assignments(name,owner,generation,expires,revoked_at) VALUES(?,?,1,?,NULL) ON CONFLICT(name) DO UPDATE SET owner=excluded.owner,generation=generation+1,expires=excluded.expires,revoked_at=NULL", name, owner, p.now().Unix()+ttl); err != nil {
		return ApplicationAssignment{}, err
	}
	if _, err = tx.Exec("UPDATE application_grants SET state='revoked' WHERE name=?", name); err != nil {
		return ApplicationAssignment{}, err
	}
	if err = tx.Commit(); err != nil {
		return ApplicationAssignment{}, err
	}
	if worker := p.workers[name]; worker != nil {
		stopApplication(worker)
		delete(p.workers, name)
	}
	return p.assignmentLocked(name)
}
func (p *PartitionRuntime) Unassign(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	tx, err := p.store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("UPDATE application_assignments SET generation=generation+1,revoked_at=COALESCE(revoked_at,?) WHERE name=?", p.now().Unix(), name)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return errors.New("assignment not found")
	}
	if _, err = tx.Exec("UPDATE application_grants SET state='revoked' WHERE name=?", name); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if worker := p.workers[name]; worker != nil {
		stopApplication(worker)
		delete(p.workers, name)
	}
	return nil
}
func (p *PartitionRuntime) Assignments(owner string) ([]ApplicationAssignment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rows, err := p.store.DB.Query("SELECT name,owner,generation,expires,revoked_at FROM application_assignments WHERE (?='' OR owner=?) ORDER BY name", owner, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ApplicationAssignment{}
	for rows.Next() {
		var a ApplicationAssignment
		var revoked sql.NullInt64
		if err = rows.Scan(&a.Name, &a.Owner, &a.Generation, &a.ExpiresAt, &revoked); err != nil {
			return nil, err
		}
		if revoked.Valid {
			v := revoked.Int64
			a.RevokedAt = &v
		}
		a.State = leaseState(a.ExpiresAt, a.RevokedAt, p.now().Unix())
		out = append(out, a)
	}
	return out, rows.Err()
}
func (p *PartitionRuntime) bindingLocked(application string) (leaseBinding, error) {
	var b leaseBinding
	var memberExpiry, assignmentExpiry int64
	var credentialExpiry sql.NullInt64
	var role string
	var bootstrap bool
	err := p.store.DB.QueryRow(`SELECT a.owner,m.generation,a.generation,l.generation,m.expires,a.expires,l.expires_at,i.role,l.bootstrap FROM application_assignments a JOIN partition_memberships m ON m.name=a.owner JOIN identities i ON i.name=a.owner JOIN identity_lifecycle l ON l.name=a.owner JOIN partition_identity_ids u ON u.name=a.owner JOIN application_custody c ON c.name=a.name AND c.owner=a.owner AND c.identity_id=u.id WHERE a.name=? AND a.revoked_at IS NULL AND m.revoked_at IS NULL AND l.revoked_at IS NULL AND l.activated_at IS NOT NULL`, application).Scan(&b.Owner, &b.Member, &b.Assignment, &b.Credential, &memberExpiry, &assignmentExpiry, &credentialExpiry, &role, &bootstrap)
	if err != nil || bootstrap || !can(role, "operate") {
		return b, errors.New("application owner authority unavailable")
	}
	b.Expires = min(memberExpiry, assignmentExpiry)
	if credentialExpiry.Valid {
		b.Expires = min(b.Expires, credentialExpiry.Int64)
	}
	if b.Expires <= p.now().Unix() {
		return b, errors.New("application owner authority expired")
	}
	return b, nil
}
func (p *PartitionRuntime) bindingValidLocked(name string) bool {
	current, err := p.bindingLocked(name)
	if err != nil {
		return false
	}
	var saved leaseBinding
	err = p.store.DB.QueryRow("SELECT owner,member_generation,assignment_generation,credential_generation FROM application_lease_bindings WHERE name=?", name).Scan(&saved.Owner, &saved.Member, &saved.Assignment, &saved.Credential)
	return err == nil && saved.Owner == current.Owner && saved.Member == current.Member && saved.Assignment == current.Assignment && saved.Credential == current.Credential
}
func (p *PartitionRuntime) principalLocked(principal Principal) bool {
	var count int
	err := p.store.DB.QueryRow(`SELECT COUNT(*) FROM partition_memberships m JOIN identities i ON i.name=m.name JOIN identity_lifecycle l ON l.name=m.name WHERE m.name=? AND m.revoked_at IS NULL AND m.expires>? AND i.hash=? AND i.role=? AND l.generation=? AND l.revoked_at IS NULL AND l.activated_at IS NOT NULL AND (l.expires_at IS NULL OR l.expires_at>?)`, principal.Name, p.now().Unix(), principal.hash, principal.Role, principal.generation, p.now().Unix()).Scan(&count)
	return err == nil && count == 1
}
func (p *PartitionRuntime) Access(principal Principal) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.principalLocked(principal)
}
func (p *PartitionRuntime) CanManageApplication(principal Principal, name string) bool {
	if principal.Role == "administrator" {
		return p.allowed[name]
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.principalLocked(principal) || !can(principal.Role, "operate") {
		return false
	}
	assignment, err := p.assignmentLocked(name)
	return err == nil && assignment.Owner == principal.Name && assignment.State == "active"
}

// These routes manage identities/admission or one's own authentication. They do
// not grant token access. Administrators still need membership for data routes.
func partitionControl(pattern string, principal Principal) bool {
	switch pattern {
	case "GET /api/v1/me", "GET /api/v1/partition", "DELETE /api/v1/session", "GET /api/v1/credentials", "POST /api/v1/credentials/rotate", "GET /api/v1/onboarding":
		return true
	}
	if principal.Role != "administrator" {
		return false
	}
	switch pattern {
	case "GET /api/v1/partition/members", "PUT /api/v1/partition/members/{name}", "DELETE /api/v1/partition/members/{name}",
		"GET /api/v1/partition/assignments", "PUT /api/v1/partition/assignments/{name}", "DELETE /api/v1/partition/assignments/{name}",
		"GET /api/v1/identities", "POST /api/v1/identities", "DELETE /api/v1/identities/{name}",
		"POST /api/v1/identities/{name}/credentials/recover", "POST /api/v1/identities/{name}/credentials/revoke",
		"POST /api/v1/credentials/issues", "POST /api/v1/onboarding/complete",
		"GET /api/v1/applications", "POST /api/v1/applications", "DELETE /api/v1/applications/{name}":
		return true
	default:
		return false
	}
}

func (s *Store) currentPrincipal(p Principal) bool {
	var count int
	err := s.DB.QueryRow("SELECT COUNT(*) FROM identities i JOIN identity_lifecycle l ON l.name=i.name WHERE i.name=? AND i.hash=? AND i.role=? AND l.generation=? AND l.revoked_at IS NULL AND l.activated_at IS NOT NULL AND (l.expires_at IS NULL OR l.expires_at>?)", p.Name, p.hash, p.Role, p.generation, time.Now().Unix()).Scan(&count)
	return err == nil && count == 1
}
