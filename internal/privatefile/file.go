// Package privatefile saves credentials without replacing existing paths.
package privatefile

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func Available(path string) error {
	if path == "" {
		return errors.New("a private output path is required")
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return errors.New("output already exists or cannot be checked; choose a new path")
	}
	return nil
}
func Read(path string) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("credential file must be regular and private (chmod 600)")
	}
	b, e := io.ReadAll(io.LimitReader(f, 8193))
	if e != nil {
		return nil, e
	}
	if len(b) > 8192 {
		return nil, errors.New("credential file too large")
	}
	return b, nil
}
func Write(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if _, e = f.Seek(0, 0); e != nil {
		return e
	}
	check, e := io.ReadAll(f)
	if e != nil {
		return e
	}
	if !bytes.Equal(b, check) {
		return errors.New("private file verification failed")
	}
	if e = f.Close(); e != nil {
		return e
	}
	// Sync the directory entry as well as the file before activating credentials.
	parent, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	e = parent.Sync()
	parent.Close()
	if e != nil {
		return e
	}
	ok = true
	return nil
}
