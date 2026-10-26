//go:build linux

package control

import (
	"golang.org/x/sys/unix"
	"os"
	"time"
)

func reapOrphans() {
	commandMu.Lock()
	defer commandMu.Unlock()
	for _, p := range allProcesses() {
		if p.Parent == os.Getpid() && p.State == "Z" && !commandChildren[p.PID] {
			var status unix.WaitStatus
			_, _ = unix.Wait4(p.PID, &status, unix.WNOHANG, nil)
		}
	}
}
func StartProcessReaper() (func(), error) {
	// Unprivileged: adopt only descendants; no UID/capability elevation is used.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return nil, err
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				reapOrphans()
				return
			case <-ticker.C:
				reapOrphans()
			}
		}
	}()
	return func() { close(stop); <-done }, nil
}
