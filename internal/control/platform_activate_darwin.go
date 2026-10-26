//go:build darwin

package control

import "golang.org/x/sys/unix"

func activatePlatform(stage, target string) error {
	return unix.RenamexNp(stage, target, unix.RENAME_EXCL)
}
