//go:build linux

package control

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProcStateAndBirthParsing(t *testing.T) {
	actual, ok := processInfo(os.Getpid())
	if !ok || actual.PID != os.Getpid() || actual.Started == 0 || actual.RSS == 0 {
		t.Fatal(actual, ok)
	}
	raw, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(raw), " (")
	end := strings.LastIndex(string(raw), ")")
	changed := string(raw[:start]) + " (odd name ) with spaces)" + string(raw[end+1:])
	parsed, ok := parseProcessStat(changed)
	if !ok || parsed.Started != actual.Started || parsed.PID != actual.PID {
		t.Fatal(parsed, ok)
	}
	s := testStore(t)
	s.sessions[os.Getpid()] = map[uint64]string{1: "token"}
	s.sessionBirth = map[int]uint64{os.Getpid(): actual.Started + 1}
	s.reapSessionsLocked()
	if len(s.sessions) != 0 {
		t.Fatal("reused PID retained stale sessions")
	}
}
func TestOrphanSupervisorIsolated(t *testing.T) {
	if os.Getenv("HSM_TEST_ORPHAN_SUPERVISOR") == "1" {
		stop, err := StartProcessReaper()
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		output, err := outputCommand(exec.Command("sh", "-c", "sleep 0.1 & echo $!"))
		if err != nil {
			t.Fatal(err)
		}
		orphan, err := strconv.Atoi(strings.TrimSpace(string(output)))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 100; i++ {
			_, err := outputCommand(exec.Command("sh", "-c", "exit 0"))
			if err != nil {
				t.Fatal("reaper stole managed wait", err)
			}
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			reapOrphans()
			if _, exists := processInfo(orphan); !exists {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("orphan remained unreaped")
		return
	}
	command := exec.Command(os.Args[0], "-test.run=^TestOrphanSupervisorIsolated$", "-test.v")
	command.Env = append(os.Environ(), "HSM_TEST_ORPHAN_SUPERVISOR=1")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("isolated child supervisor failed: %v %s", err, output)
	}
}
