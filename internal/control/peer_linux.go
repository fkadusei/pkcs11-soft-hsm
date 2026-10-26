//go:build linux

package control

import (
	"golang.org/x/sys/unix"
	"net"
	"os"
)

func trustedPeer(c net.Conn, pid int) bool {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	if raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil {
		return false
	}
	return err == nil && cred != nil && int(cred.Pid) == pid && int(cred.Uid) == os.Getuid()
}
func processAlive(pid int) bool {
	info, ok := processInfo(pid)
	return ok && info.State != "Z" && info.State != "X"
}
func processGroup(pid int) (int, error) { return unix.Getpgid(pid) }
