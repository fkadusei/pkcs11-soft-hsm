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

func recoverConfigurationCommand(args []string) error {
	fs := flag.NewFlagSet("recover-config", flag.ContinueOnError)
	var o auditwitness.ConfigurationRecoveryOptions
	fs.StringVar(&o.Archive, "archive", "", "encrypted original TLS/service configuration archive")
	fs.StringVar(&o.IdentityFile, "identity-file", "", "separate private X25519 age identity")
	fs.StringVar(&o.ArchiveSHA256, "archive-sha256", "", "independently trusted configuration ciphertext digest")
	fs.StringVar(&o.PublicKey, "public-key", "", "independently trusted witness public pin")
	fs.StringVar(&o.CheckpointFile, "checkpoint", "", "retained signed checkpoint")
	fs.StringVar(&o.StateDirectory, "state-dir", "", "separately validated recovered witness state")
	fs.StringVar(&o.Target, "target-dir", "", "new private configuration directory; no activation")
	fs.StringVar(&o.CAFingerprint, "ca-sha256", "", "independently trusted original CA DER SHA-256")
	fs.StringVar(&o.LeafFingerprint, "leaf-sha256", "", "independently trusted original server certificate DER SHA-256")
	fs.StringVar(&o.SourceContext, "source-context", "", "reviewed original source context")
	fs.StringVar(&o.SourceNamespace, "source-namespace", "", "reviewed original source namespace")
	fs.StringVar(&o.SourcePVCUID, "source-pvc-uid", "", "reviewed original source PVC UID")
	fs.StringVar(&o.SourceURL, "source-url", "", "reviewed original loopback source origin")
	if e := fs.Parse(args); e != nil {
		return e
	}
	r, e := auditwitness.RecoverConfiguration(o)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}
