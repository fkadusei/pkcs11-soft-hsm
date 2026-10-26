package control

import (
	"bytes"
	"os/exec"
	"sync"
)

// The orphan reaper must never consume children owned by exec.Cmd.Wait.
// Registration and proc inspection share this lock, including the Start window.
var commandMu sync.Mutex
var commandChildren = map[int]bool{}

func startCommand(cmd *exec.Cmd) error {
	commandMu.Lock()
	defer commandMu.Unlock()
	if err := cmd.Start(); err != nil {
		return err
	}
	commandChildren[cmd.Process.Pid] = true
	return nil
}
func waitCommand(cmd *exec.Cmd) error {
	err := cmd.Wait()
	commandMu.Lock()
	delete(commandChildren, cmd.Process.Pid)
	commandMu.Unlock()
	return err
}
func outputCommand(cmd *exec.Cmd) ([]byte, error) {
	var output bytes.Buffer
	cmd.Stdout = &output
	if err := startCommand(cmd); err != nil {
		return nil, err
	}
	err := waitCommand(cmd)
	return output.Bytes(), err
}
