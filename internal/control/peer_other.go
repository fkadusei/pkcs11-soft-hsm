//go:build !linux

package control

import (
	"errors"
	"net"
)

// The qualified gateway is Linux-only. Host unit tests do not open this listener.
func trustedPeer(c net.Conn, pid int) bool { return false }
func processAlive(pid int) bool            { return false }
func processGroup(pid int) (int, error)    { return 0, errors.New("Linux worker registration required") }
