package main

import (
	"example.com/soft-hsm/internal/control"
	"example.com/soft-hsm/internal/privatefile"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSavedBeforeActivationAndResume(t *testing.T) {
	store, e := control.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer store.DB.Close()
	if e = store.Bootstrap(); e != nil {
		t.Fatal(e)
	}
	bootstrap, _ := os.ReadFile(filepath.Join(store.Dir, "bootstrap-admin.key"))
	server := httptest.NewServer((&control.Server{Store: store, Gateway: &control.Gateway{}}).Handler())
	defer server.Close()
	c, e := newManagementClient(server.URL, strings.TrimSpace(string(bootstrap)))
	if e != nil {
		t.Fatal(e)
	}
	output := filepath.Join(t.TempDir(), "dev.key")
	if e = credentialCommand(c, []string{"onboard", "--name", "dev", "--output", output, "--ttl", "2h"}); e != nil {
		t.Fatal(e)
	}
	secret, e := privatefile.Read(output)
	if e != nil {
		t.Fatal(e)
	}
	old := strings.TrimSpace(string(secret))
	if _, e = store.Authenticate(old); e != nil {
		t.Fatal(e)
	}
	dev, _ := newManagementClient(server.URL, old)
	if e = credentialCommand(dev, []string{"rotate", "--output", output}); e == nil {
		t.Fatal("overwrite accepted")
	}
	if _, e = store.Authenticate(old); e != nil {
		t.Fatal("failed save revoked old credential")
	}
	if e = credentialCommand(dev, []string{"rotate", "--output", filepath.Join(t.TempDir(), "missing", "next.key")}); e == nil {
		t.Fatal("inaccessible output accepted")
	}
	if _, e = store.Authenticate(old); e != nil {
		t.Fatal("failed write revoked old credential")
	}
	// Save a pending rotation, then resume as after a lost activation response.
	issue, e := store.IssueCredential("dev", "", 3600, "rotate")
	if e != nil {
		t.Fatal(e)
	}
	next := filepath.Join(t.TempDir(), "next.key")
	if e = privatefile.Write(next, []byte(issue.Credential+"\n")); e != nil {
		t.Fatal(e)
	}
	ticket := []byte(`{"issue_id":"` + issue.ID + `","name":"dev","role":"operator"}`)
	if e = privatefile.Write(next+".pending.json", ticket); e != nil {
		t.Fatal(e)
	}
	if e = activateSaved(dev, next); e != nil {
		t.Fatal(e)
	}
	if e = activateSaved(dev, next); e != nil {
		t.Fatal("uncertain activation retry failed", e)
	}
	if _, e = store.Authenticate(old); e == nil {
		t.Fatal("old credential survived rotation")
	}
}
func TestManagementTransportBoundaries(t *testing.T) {
	for _, u := range []string{"http://example.com", "http://u:p@localhost", "http://localhost/?secret=x", "ftp://localhost", "https://host/path"} {
		if _, e := newManagementClient(u, "x"); e == nil {
			t.Fatal("unsafe URL accepted", u)
		}
	}
}
