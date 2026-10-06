//go:build linux

package control

import (
	"encoding/json"
	"github.com/miekg/pkcs11"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClosedAuditDatabaseRefusesLease(t *testing.T) {
	s, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	socket := filepath.Join(s.Dir, "private", "policy.sock")
	listener, e := s.ServePolicy(socket)
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	s.DB.Close()
	c, e := net.Dial("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if e = json.NewEncoder(c).Encode(Call{Function: "C_GenerateRandom", PID: os.Getpid(), Caller: "application", UserType: -1}); e != nil {
		t.Fatal(e)
	}
	var reply Reply
	if e = json.NewDecoder(c).Decode(&reply); e != nil {
		t.Fatal(e)
	}
	if reply.RV != pkcs11.CKR_DEVICE_ERROR {
		t.Fatalf("closed audit issued executable lease: %#x", reply.RV)
	}
}
