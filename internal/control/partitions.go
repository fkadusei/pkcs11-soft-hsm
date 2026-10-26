package control

// Experimental P1 boundary. Each runtime owns exactly one private partition.
// Application socket mounts are deployment-issued bearer capabilities, not
// authentication of individual processes which share that mount.
import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ApplicationGrant struct {
	Name         string `json:"name"`
	Partition    string `json:"partition"`
	PartitionUID string `json:"partition_uid"`
	Generation   string `json:"generation"`
	ExpiresAt    int64  `json:"expires_at"`
	State        string `json:"state"`
	Socket       string `json:"socket"`
	Owner        string `json:"owner"`
}
type applicationWorker struct {
	grant  ApplicationGrant
	secret string
	cmd    *exec.Cmd
	done   chan struct{}
}
type PartitionRuntime struct {
	mu                                sync.Mutex
	store                             *Store
	ID, UID, base, module, management string
	allowed                           map[string]bool
	workers                           map[string]*applicationWorker
	ready                             bool
	group                             func(int) (int, error)
	now                               func() time.Time
}

func NewPartitionRuntime(s *Store, id, base, module string, applications []string) (*PartitionRuntime, error) {
	if !identifier.MatchString(id) || !filepath.IsAbs(base) || len(applications) == 0 || len(applications) > 32 {
		return nil, errors.New("partition requires a valid ID, absolute socket directory and 1..32 preprovisioned applications")
	}
	allowed := map[string]bool{}
	for _, name := range applications {
		if !identifier.MatchString(name) || allowed[name] {
			return nil, errors.New("invalid or duplicate application mount name")
		}
		if len(filepath.Join(base, name, "pkcs11.sock")) > 100 {
			return nil, errors.New("application socket path too long")
		}
		allowed[name] = true
	}
	// Bind persistent authority to this immutable partition. Never relabel a store.
	if _, err := s.DB.Exec(applicationGrantsSchema + ";" + membershipSchema); err != nil {
		return nil, err
	}
	if _, err := s.DB.Exec("INSERT OR IGNORE INTO settings(name,value) VALUES('partition_id',?)", id); err != nil {
		return nil, err
	}
	var saved string
	if err := s.DB.QueryRow("SELECT value FROM settings WHERE name='partition_id'").Scan(&saved); err != nil || saved != id {
		return nil, errors.New("partition ID does not match this private store")
	}
	if err := s.SaveSetting("partition_applications", applications); err != nil {
		return nil, err
	}
	// Friendly names are not unique across deployments. Bind recovery to a
	// persistent random partition identity as well as the configured name.
	uid, err := RandomSecret()
	if err != nil {
		return nil, err
	}
	if _, err = s.DB.Exec("INSERT OR IGNORE INTO settings(name,value) VALUES('partition_uid',?)", uid); err != nil {
		return nil, err
	}
	if err = s.DB.QueryRow("SELECT value FROM settings WHERE name='partition_uid'").Scan(&uid); err != nil || len(uid) != 64 {
		return nil, errors.New("invalid persistent partition identity")
	}
	// No registration or process identity survives a control-plane restart.
	if _, err := s.DB.Exec("UPDATE application_grants SET state='revoked'"); err != nil {
		return nil, err
	}
	secret, err := RandomSecret()
	if err != nil {
		return nil, err
	}
	p := &PartitionRuntime{store: s, ID: id, UID: uid, base: base, module: module, management: secret, allowed: allowed, workers: map[string]*applicationWorker{}, group: processGroup, now: time.Now}
	s.partition = p
	return p, nil
}
func (p *PartitionRuntime) ManagementAdmission() string { return p.management }
func (p *PartitionRuntime) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ready = true
	return nil
}
func (p *PartitionRuntime) Ready() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.ready }
func stopApplication(w *applicationWorker) {
	select {
	case <-w.done:
		return
	default:
	}
	_ = syscall.Kill(-w.cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-w.done:
	case <-time.After(2 * time.Second):
		_ = syscall.Kill(-w.cmd.Process.Pid, syscall.SIGKILL)
		<-w.done
	}
}
func (p *PartitionRuntime) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ready = false
	_, err := p.store.DB.Exec("UPDATE application_grants SET state='revoked'")
	for _, w := range p.workers {
		stopApplication(w)
	}
	p.workers = map[string]*applicationWorker{}
	return err
}
func (p *PartitionRuntime) Register(name string, ttl int64) (ApplicationGrant, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.ready || !p.allowed[name] || ttl < 1 || ttl > 86400 {
		return ApplicationGrant{}, errors.New("application must have a preprovisioned mount; lifetime must be 1..86400 seconds")
	}
	if w := p.workers[name]; w != nil {
		if w.grant.ExpiresAt > p.now().Unix() {
			select {
			case <-w.done:
			default:
				return ApplicationGrant{}, errors.New("application already registered; revoke before readmission")
			}
		}
		stopApplication(w)
		delete(p.workers, name)
	}
	binding, err := p.bindingLocked(name)
	if err != nil {
		return ApplicationGrant{}, err
	}
	secret, err := RandomSecret()
	if err != nil {
		return ApplicationGrant{}, err
	}
	generation, err := RandomSecret()
	if err != nil {
		return ApplicationGrant{}, err
	}
	socket := filepath.Join(p.base, name, "pkcs11.sock")
	if err = os.MkdirAll(filepath.Dir(socket), 0750); err != nil {
		return ApplicationGrant{}, err
	}
	if err = os.Remove(socket); err != nil && !os.IsNotExist(err) {
		return ApplicationGrant{}, err
	}
	grant := ApplicationGrant{Name: name, Partition: p.ID, PartitionUID: p.UID, Generation: generation, Owner: binding.Owner, ExpiresAt: min(p.now().Unix()+ttl, binding.Expires), State: "active", Socket: socket}
	if _, err = p.store.DB.Exec("INSERT INTO application_grants(name,generation,expires,state) VALUES(?,?,?,'active') ON CONFLICT(name) DO UPDATE SET generation=excluded.generation,expires=excluded.expires,state='active'", name, generation, grant.ExpiresAt); err != nil {
		return ApplicationGrant{}, err
	}
	if _, err = p.store.DB.Exec("INSERT INTO application_lease_bindings(name,owner,member_generation,assignment_generation,credential_generation) VALUES(?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET owner=excluded.owner,member_generation=excluded.member_generation,assignment_generation=excluded.assignment_generation,credential_generation=excluded.credential_generation", name, binding.Owner, binding.Member, binding.Assignment, binding.Credential); err != nil {
		return ApplicationGrant{}, err
	}
	cmd := exec.Command("p11-kit", "server", "--foreground", "--name", socket, "--provider", p.module, "pkcs11:")
	environment := []string{}
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "HSM_MANAGEMENT_ADMISSION=") {
			environment = append(environment, value)
		}
	}
	cmd.Env = append(environment, "HSM_CALLER=application", "HSM_PARTITION="+p.ID, "HSM_APPLICATION="+name, "HSM_ADMISSION="+secret)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		_, _ = p.store.DB.Exec("UPDATE application_grants SET state='revoked' WHERE name=?", name)
		return ApplicationGrant{}, errors.New("application worker unavailable")
	}
	w := &applicationWorker{grant: grant, secret: secret, cmd: cmd, done: make(chan struct{})}
	p.workers[name] = w
	go func() { _ = cmd.Wait(); _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); close(w.done) }()
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		select {
		case <-w.done:
			return ApplicationGrant{}, errors.New("application worker exited")
		default:
		}
		if info, e := os.Stat(socket); e == nil && info.Mode()&os.ModeSocket != 0 {
			return grant, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	stopApplication(w)
	_, _ = p.store.DB.Exec("UPDATE application_grants SET state='revoked' WHERE name=?", name)
	return ApplicationGrant{}, errors.New("application worker socket unavailable")
}
func (p *PartitionRuntime) Revoke(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.allowed[name] {
		return errors.New("unknown application")
	}
	// Persist denial before terminating the worker and its in-progress sessions.
	if _, err := p.store.DB.Exec("UPDATE application_grants SET state='revoked' WHERE name=?", name); err != nil {
		return err
	}
	if w := p.workers[name]; w != nil {
		stopApplication(w)
		delete(p.workers, name)
	}
	return nil
}
func (p *PartitionRuntime) Grants() ([]ApplicationGrant, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rows, err := p.store.DB.Query("SELECT name,generation,expires,state FROM application_grants ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ApplicationGrant{}
	for rows.Next() {
		var g ApplicationGrant
		if err = rows.Scan(&g.Name, &g.Generation, &g.ExpiresAt, &g.State); err != nil {
			return nil, err
		}
		g.Partition = p.ID
		g.PartitionUID = p.UID
		g.Socket = filepath.Join(p.base, g.Name, "pkcs11.sock")
		if g.State == "active" && g.ExpiresAt <= p.now().Unix() {
			g.State = "expired"
		}
		if g.State == "active" {
			w := p.workers[g.Name]
			if w == nil {
				g.State = "unavailable"
			} else {
				select {
				case <-w.done:
					g.State = "unavailable"
				default:
				}
			}
		}
		out = append(out, g)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for i := range out {
		_ = p.store.DB.QueryRow("SELECT owner FROM application_lease_bindings WHERE name=?", out[i].Name).Scan(&out[i].Owner)
		if out[i].State == "active" && !p.bindingValidLocked(out[i].Name) {
			out[i].State = "authority-invalidated"
		}
	}
	return out, nil
}
func (p *PartitionRuntime) authorize(c Call) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.ready || c.Partition != p.ID || len(c.Admission) != 64 {
		return false
	}
	if c.Caller == "management" {
		return c.Application == "" && subtle.ConstantTimeCompare([]byte(c.Admission), []byte(p.management)) == 1 && p.principalLocked(Principal{Name: c.Principal, Role: c.PrincipalRole, hash: c.PrincipalHash, generation: c.PrincipalGeneration})
	}
	if c.Caller != "application" {
		return false
	}
	w := p.workers[c.Application]
	if w == nil || w.grant.ExpiresAt <= p.now().Unix() || subtle.ConstantTimeCompare([]byte(c.Admission), []byte(w.secret)) != 1 {
		return false
	}
	select {
	case <-w.done:
		return false
	default:
	}
	group, err := p.group(c.PID)
	if err != nil || group != w.cmd.Process.Pid {
		return false
	}
	var generation, state string
	var expires int64
	if p.store.DB.QueryRow("SELECT generation,expires,state FROM application_grants WHERE name=?", c.Application).Scan(&generation, &expires, &state) != nil {
		return false
	}
	return state == "active" && expires > p.now().Unix() && generation == w.grant.Generation && p.bindingValidLocked(c.Application)
}
func (p *PartitionRuntime) actor(c Call) string {
	// Never include unverified client labels or admission capabilities in audit.
	if c.Partition == p.ID && c.Caller == "application" && p.allowed[c.Application] {
		p.mu.Lock()
		defer p.mu.Unlock()
		if worker := p.workers[c.Application]; worker != nil && subtle.ConstantTimeCompare([]byte(worker.secret), []byte(c.Admission)) == 1 {
			return fmt.Sprintf("partition:%s:application:%s:grant:%s", p.ID, c.Application, worker.grant.Generation) + ":owner:" + worker.grant.Owner
		}
		return "partition:" + p.ID + ":unverified"
	}
	if c.Caller == "management" && c.Principal != "" {
		return "partition:" + p.ID + ":management:" + c.Principal
	}
	return "partition:" + p.ID + ":" + strings.TrimSuffix(c.Caller, "\n")
}
