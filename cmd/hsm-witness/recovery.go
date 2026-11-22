package main

import (
	"encoding/json"
	"flag"
	"os"

	"example.com/soft-hsm/internal/auditwitness"
)

func recoverCommand(args []string) error {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	var o auditwitness.RecoveryOptions
	fs.StringVar(&o.Archive, "archive", "", "encrypted witness-state archive")
	fs.StringVar(&o.IdentityFile, "identity-file", "", "separate private X25519 age identity")
	fs.StringVar(&o.ArchiveSHA256, "archive-sha256", "", "independently trusted ciphertext digest")
	fs.StringVar(&o.PublicKey, "public-key", "", "independently trusted witness signing public pin")
	fs.StringVar(&o.CheckpointFile, "checkpoint", "", "independently retained signed checkpoint; must match exactly")
	fs.StringVar(&o.Target, "target-dir", "", "new nonexistent directory under an owner-only private parent")
	if e := fs.Parse(args); e != nil {
		return e
	}
	r, e := auditwitness.Recover(o)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}
