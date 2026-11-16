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

func TestWitnessOutageNativeResultWithholdingAndCleanup(t *testing.T) {
	fixture := newWitnessFixture(t)
	store := witnessedStore(t, fixture)
	socket := filepath.Join(store.Dir, "private", "policy.sock")
	listener, e := store.ServePolicy(socket)
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	connect := func(function string) (net.Conn, *json.Decoder, Reply) {
		connection, e := net.Dial("unix", socket)
		if e != nil {
			t.Fatal(e)
		}
		_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
		if e = json.NewEncoder(connection).Encode(Call{Function: function, PID: os.Getpid(), Caller: "application", UserType: -1}); e != nil {
			t.Fatal(e)
		}
		decoder := json.NewDecoder(connection)
		var reply Reply
		if e = decoder.Decode(&reply); e != nil {
			t.Fatal(e)
		}
		return connection, decoder, reply
	}
	connection, decoder, reply := connect("C_GenerateRandom")
	if reply.RV != 0 {
		t.Fatal("valid witnessed native intent refused", reply.RV)
	}
	fixture.unavailable.Store(true)
	executed := true
	if e = json.NewEncoder(connection).Encode(Result{RV: 0, Executed: &executed}); e != nil {
		t.Fatal(e)
	}
	if e = decoder.Decode(&reply); e != nil {
		t.Fatal(e)
	}
	connection.Close()
	if reply.RV != pkcs11.CKR_DEVICE_ERROR {
		t.Fatal("native result released without completion acknowledgement", reply.RV)
	}
	connection, _, reply = connect("C_GenerateRandom")
	connection.Close()
	if reply.RV != pkcs11.CKR_DEVICE_ERROR {
		t.Fatal("new native crypto admitted during outage")
	}
	connection, decoder, reply = connect("C_CloseSession")
	if reply.RV != 0 {
		t.Fatal("durable cleanup refused during witness outage", reply.RV)
	}
	if e = json.NewEncoder(connection).Encode(Result{RV: 0}); e != nil {
		t.Fatal(e)
	}
	if e = decoder.Decode(&reply); e != nil {
		t.Fatal(e)
	}
	connection.Close()
	if reply.RV != 0 {
		t.Fatal("cleanup failed", reply.RV)
	}
	fixture.unavailable.Store(false)
	if store.AuditIntegrity()["integrity"] != "verified" {
		t.Fatal("deferred native evidence did not synchronize")
	}
	verifyWitnessedExport(t, store, fixture)
}
