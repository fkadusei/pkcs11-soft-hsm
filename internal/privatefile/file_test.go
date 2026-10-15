package privatefile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credential")
	if e := Write(path, []byte("private\n")); e != nil {
		t.Fatal(e)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	if e := Write(path, []byte("replacement")); e == nil {
		t.Fatal("overwrote credential")
	}
	if b, e := Read(path); e != nil || string(b) != "private\n" {
		t.Fatal(e)
	}
	os.Chmod(path, 0644)
	if _, e := Read(path); e == nil {
		t.Fatal("read exposed file")
	}
	link := filepath.Join(dir, "symlink")
	os.Symlink(path, link)
	if _, e := Read(link); e == nil {
		t.Fatal("read symlink")
	}
	if e := Write(link, []byte("replacement")); e == nil {
		t.Fatal("followed output symlink")
	}
}
