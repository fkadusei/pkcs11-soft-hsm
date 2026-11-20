package control

import (
	"context"
	"encoding/json"
	"errors"
	"example.com/soft-hsm/internal/p11"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type Gateway struct {
	mu        sync.Mutex
	cmd       *exec.Cmd
	Socket    string
	Module    string
	Partition *PartitionRuntime
}

func (g *Gateway) Start() error {
	if g.Partition != nil {
		return g.Partition.Start()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cmd != nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(g.Socket), 0750); err != nil {
		return err
	}
	if err := os.Remove(g.Socket); err != nil && !os.IsNotExist(err) {
		return err
	}
	cmd := exec.Command("p11-kit", "server", "--foreground", "--name", g.Socket, "--provider", g.Module, "pkcs11:")
	cmd.Env = append(os.Environ(), "HSM_CALLER=application")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stderr = os.Stderr
	if err := startCommand(cmd); err != nil {
		return err
	}
	g.cmd = cmd
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		if info, err := os.Stat(g.Socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	_ = waitCommand(cmd)
	g.cmd = nil
	return errors.New("PKCS#11 gateway did not create its socket")
}
func (g *Gateway) Stop() error {
	if g.Partition != nil {
		return g.Partition.Stop()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cmd == nil {
		return nil
	}
	cmd := g.cmd
	g.cmd = nil
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- waitCommand(cmd) }()
	select {
	case <-done:
		return nil
	case <-time.After(5 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		return nil
	}
}
func (g *Gateway) Ready() bool {
	if g.Partition != nil {
		return g.Partition.Ready()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cmd == nil {
		return false
	}
	info, err := os.Stat(g.Socket)
	return err == nil && info.Mode()&os.ModeSocket != 0 && processAlive(g.cmd.Process.Pid)
}

func RunWorker(r p11.Request) (json.RawMessage, error) {
	return runWorkerConfig(r, "")
}
func RunProbeWorker(r p11.Request) (json.RawMessage, error) {
	return runWorkerTimeout(r, "", 45*time.Second)
}
func runWorkerConfig(r p11.Request, config string) (json.RawMessage, error) {
	return runWorkerTimeout(r, config, 0)
}
func runWorkerTimeout(r p11.Request, config string, timeout time.Duration) (json.RawMessage, error) {
	return runWorkerAs(r, config, timeout, nil)
}
func runWorkerAs(r p11.Request, config string, timeout time.Duration, principal *Principal, provision ...string) (json.RawMessage, error) {
	return runWorkerBounded(context.Background(), r, config, timeout, principal, 0, provision...)
}
func runWorkerBounded(parent context.Context, r p11.Request, config string, timeout time.Duration, principal *Principal, maximum int, provision ...string) (json.RawMessage, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx := parent
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, self, "worker")
	cmd.Env = append(os.Environ(), "HSM_CALLER=management")
	if os.Getenv("HSM_PARTITION") != "" {
		cmd.Env = append(cmd.Env, "HSM_APPLICATION=", "HSM_ADMISSION="+os.Getenv("HSM_MANAGEMENT_ADMISSION"))
	}
	if principal != nil {
		cmd.Env = append(cmd.Env, "HSM_PRINCIPAL="+principal.Name, "HSM_PRINCIPAL_ROLE="+principal.Role, "HSM_PRINCIPAL_HASH="+principal.hash, "HSM_PRINCIPAL_GENERATION="+strconv.FormatInt(principal.generation, 10))
	}
	if len(provision) == 2 {
		cmd.Env = append(cmd.Env, "HSM_KEY_PROVISION_ID="+provision[0], "HSM_KEY_PROVISION_NONCE="+provision[1])
	}
	if config != "" {
		cmd.Env = append(cmd.Env, "SOFTHSM2_CONF="+config)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	go func() { defer in.Close(); _ = json.NewEncoder(in).Encode(r) }()
	var output []byte
	if maximum > 0 {
		capture := &scannerCapture{maximum: maximum}
		cmd.Stdout = capture
		if err = startCommand(cmd); err == nil {
			err = waitCommand(cmd)
		}
		output = capture.body.Bytes()
	} else {
		output, err = outputCommand(cmd)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("probe worker timed out; inspect audit before retrying")
		}
		return nil, fmt.Errorf("PKCS#11 worker unavailable")
	}
	var result struct {
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
	}
	if json.Unmarshal(output, &result) != nil {
		return nil, errors.New("invalid worker result")
	}
	if result.Error != "" {
		return nil, errors.New(result.Error)
	}
	return result.Data, nil
}
