package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"example.com/soft-hsm/internal/control"
	"example.com/soft-hsm/internal/privatefile"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func scannerCommand(c *managementClient, args []string) error {
	if len(args) == 0 {
		return errors.New("scanner requires list, onboard, rotate, revoke or activate")
	}
	command := args[0]
	fs := flag.NewFlagSet("scanner "+command, flag.ContinueOnError)
	name := fs.String("name", "", "individual machine identity")
	certificate := fs.String("certificate-file", "", "public leaf client certificate")
	scopes := fs.String("scopes", "probe.read", "comma-separated scanner scopes")
	ttl := fs.Duration("ttl", 24*time.Hour, "credential lifetime, up to 30 days")
	output := fs.String("output", "", "new private credential output")
	if e := fs.Parse(args[1:]); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected scanner arguments")
	}
	if command == "list" {
		var out []control.ScannerMetadata
		if e := c.request("GET", "/api/v1/scanners", nil, &out); e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	if !scannerName(*name) {
		return errors.New("valid scanner name required")
	}
	base := "/api/v1/scanners/" + *name
	if command == "revoke" {
		return c.request("DELETE", base, nil, nil)
	}
	if command == "activate" {
		return activateScannerSaved(c, base, *name, *output)
	}
	if command != "onboard" && command != "rotate" {
		return errors.New("unknown scanner command")
	}
	if *ttl < time.Second || *ttl%time.Second != 0 || *ttl > 30*24*time.Hour {
		return errors.New("scanner ttl must be whole seconds through 30 days")
	}
	if e := privatefile.Available(*output); e != nil {
		return e
	}
	if e := privatefile.Available(*output + ".pending.json"); e != nil {
		return e
	}
	file, e := os.Open(*certificate)
	if e != nil {
		return errors.New("public client certificate unavailable")
	}
	raw, e := io.ReadAll(io.LimitReader(file, 65537))
	file.Close()
	if e != nil || len(raw) > 65536 {
		return errors.New("client certificate size invalid")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return errors.New("public PEM client certificate required")
	}
	leaf, e := x509.ParseCertificate(block.Bytes)
	if e != nil || leaf.IsCA || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return errors.New("current leaf client certificate required")
	}
	clientUsage := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			clientUsage = true
		}
	}
	if !clientUsage {
		return errors.New("clientAuth certificate usage required")
	}
	digest := sha256.Sum256(leaf.Raw)
	var issue control.ScannerIssue
	if e = c.request("POST", base+"/issues", map[string]any{"create": command == "onboard", "certificate_sha256": hex.EncodeToString(digest[:]), "scopes": strings.Split(*scopes, ","), "ttl_seconds": int64(*ttl / time.Second)}, &issue); e != nil {
		return e
	}
	secret := issue.Credential
	issue.Credential = ""
	encoded, _ := json.Marshal(issue)
	if e = privatefile.Write(*output+".pending.json", append(encoded, '\n')); e != nil {
		return e
	}
	if e = privatefile.Write(*output, []byte(secret+"\n")); e != nil {
		return e
	}
	return activateScannerSaved(c, base, *name, *output)
}
func scannerName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for i, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && (c == '_' || c == '-')) {
			return false
		}
	}
	return true
}
func activateScannerSaved(c *managementClient, base, name, path string) error {
	secret, e := privatefile.Read(path)
	if e != nil {
		return e
	}
	ticket, e := privatefile.Read(path + ".pending.json")
	if e != nil {
		return e
	}
	var issue control.ScannerIssue
	decoder := json.NewDecoder(bytes.NewReader(ticket))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&issue) != nil || issue.Credential != "" || issue.Name != name {
		return errors.New("saved scanner ticket differs")
	}
	var meta control.ScannerMetadata
	if e = c.request("POST", base+"/activate", map[string]string{"issue_id": issue.ID, "proof": strings.TrimSpace(string(secret))}, &meta); e != nil {
		return fmt.Errorf("scanner activation unconfirmed; retain saved files and inspect before resuming: %w", e)
	}
	fmt.Printf("Scanner %s saved and activated, generation %d. Verify its mTLS probe before application use.\n", meta.Name, meta.Generation)
	return nil
}
