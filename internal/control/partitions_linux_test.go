//go:build linux

package control

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/pkcs11"
)

// A simulated trusted provider exercises the real policy wire protocol. It
// never performs cryptography; assertions concern admission/audit ordering.
func TestPartitionAuthorityLossAcrossPolicyLease(t *testing.T) {
	for _, phase := range []string{"latency", "completion"} {
		t.Run(phase, func(t *testing.T) {
			s := testStore(t)
			p, err := NewPartitionRuntime(s, "alpha", "/run/gateway", "/module", []string{"signer"})
			if err != nil {
				t.Fatal(err)
			}
			_ = p.Start()
			var clock atomic.Int64
			clock.Store(100)
			p.now = func() time.Time { return time.Unix(clock.Load(), 0) }
			p.group = func(int) (int, error) { return os.Getpid(), nil }
			secret := strings.Repeat("a", 64)
			binding := testAssignment(t, s, p, "signer")
			p.workers["signer"] = &applicationWorker{grant: ApplicationGrant{Generation: "generation", ExpiresAt: 200}, secret: secret, cmd: &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}, done: make(chan struct{})}
			_, err = s.DB.Exec("INSERT INTO application_grants VALUES('signer','generation',200,'active')")
			if err != nil {
				t.Fatal(err)
			}
			testBinding(t, s, "signer", binding)
			if phase == "latency" {
				s.Faults.LatencyMS = 150
			}
			// Keep the Unix address under the Linux socket limit even for long test names.
			dir, err := os.MkdirTemp("", "p1-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			path := filepath.Join(dir, "policy.sock")
			listener, err := s.ServePolicy(path)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			conn, err := net.Dial("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			c := Call{Function: "C_SignFinal", PID: os.Getpid(), Caller: "application", Partition: "alpha", Application: "signer", Admission: secret}
			if err = json.NewEncoder(conn).Encode(c); err != nil {
				t.Fatal(err)
			}
			decoder := json.NewDecoder(conn)
			var reply Reply
			if phase == "latency" {
				// Wait for durable intent rather than guessing when the request was received.
				for i := 0; i < 100; i++ {
					var n int
					_ = s.DB.QueryRow("SELECT COUNT(*) FROM audit WHERE function='C_SignFinal'").Scan(&n)
					if n > 0 {
						break
					}
					time.Sleep(time.Millisecond)
				}
				clock.Store(200)
				if err = decoder.Decode(&reply); err != nil || reply.RV != pkcs11.CKR_ACTION_PROHIBITED {
					t.Fatal(reply, err)
				}
			} else {
				if err = decoder.Decode(&reply); err != nil || reply.RV != 0 {
					t.Fatal(reply, err)
				}
				clock.Store(200)
				executed := true
				if err = json.NewEncoder(conn).Encode(Result{RV: 0, Executed: &executed}); err != nil {
					t.Fatal(err)
				}
				if err = decoder.Decode(&reply); err != nil || reply.RV != pkcs11.CKR_ACTION_PROHIBITED {
					t.Fatal(reply, err)
				}
				var status, reason string
				var rv int
				if err = s.DB.QueryRow("SELECT status,rv,reason FROM audit WHERE function='C_SignFinal'").Scan(&status, &rv, &reason); err != nil || status != "completed" || rv != 0 || !strings.Contains(reason, "result withheld") {
					t.Fatal(status, rv, reason, err)
				}
			}
		})
	}
}
