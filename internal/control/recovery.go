package control

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/privatefile"
)

// LockData excludes a second daemon and offline management recovery on this PVC.
// Host and cluster administrators remain trusted and can bypass advisory locks.
func LockData(dir string) (*os.File, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(dir, "service.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("data store is in use; stop the HSM service before recovery")
	}
	return f, nil
}
func RecoverManagement(dir, name, output string, ttl int64) (CredentialMetadata, error) {
	return RecoverManagementWithAudit(dir, name, output, ttl, nil)
}
func RecoverManagementWithAudit(dir, name, output string, ttl int64, config *auditlog.Config) (CredentialMetadata, error) {
	var empty CredentialMetadata
	if e := privatefile.Available(output); e != nil {
		return empty, e
	}
	if e := privatefile.Available(output + ".pending.json"); e != nil {
		return empty, e
	}
	// An offline recovery must not accidentally initialize an empty lab.
	if _, e := os.Stat(filepath.Join(dir, "management.sqlite")); e != nil {
		return empty, errors.New("existing management database required")
	}
	lock, e := LockData(dir)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	s, e := OpenWithAudit(dir, config)
	if e != nil {
		return empty, e
	}
	defer s.DB.Close()
	m, e := s.CredentialMetadata(name)
	if e != nil || m.Role != "administrator" {
		return empty, errors.New("recovery requires an existing administrator identity")
	}
	id, e := s.Intent("trusted-host-operator", "management:offline-credential-recovery", "", 0)
	if e != nil {
		return empty, e
	}
	result := uint64(500)
	defer func() {
		if result != 200 {
			_ = s.Complete(id, "completed", result, "")
		}
	}()
	issue, e := s.IssueCredential(name, "", ttl, "recover")
	if e != nil {
		return empty, e
	}
	secret := issue.Credential
	issue.Credential = ""
	ticket, e := json.Marshal(issue)
	if e != nil {
		return empty, e
	}
	if e = privatefile.Write(output+".pending.json", append(ticket, '\n')); e != nil {
		return empty, e
	}
	if e = privatefile.Write(output, []byte(secret+"\n")); e != nil {
		return empty, e
	}
	meta, e := s.ActivateCredential(issue.ID, secret)
	if e != nil {
		return empty, e
	}
	result = 200
	// Explicit completion is required before success is reported.
	if e = s.Complete(id, "completed", result, ""); e != nil {
		return empty, e
	}
	return meta, nil
}
