// hsm-audit verifies metadata-only exports against a separately selected witness.
package main

import (
	"bytes"
	"encoding/json"
	"example.com/soft-hsm/internal/privatefile"
	"flag"
	"fmt"
	"log"
	"os"

	"example.com/soft-hsm/internal/auditlog"
)

func main() {
	if e := run(); e != nil {
		log.Fatal(e)
	}
}
func run() error {
	configPath := flag.String("witness-config", "", "private observer configuration with independently delivered pin")
	input := flag.String("input", "", "complete metadata-only JSONL export")
	previousPath := flag.String("previous-checkpoint", "", "earlier privately retained observer checkpoint")
	checkpointOutput := flag.String("checkpoint-output", "", "new private checkpoint output path")
	flag.Parse()
	if *configPath == "" || *input == "" {
		return fmt.Errorf("witness-config and input are required")
	}
	config, e := auditlog.ReadConfig(*configPath)
	if e != nil {
		return e
	}
	client, e := auditlog.NewClient(*config)
	if e != nil {
		return e
	}
	file, e := os.Open(*input)
	if e != nil {
		return fmt.Errorf("audit export unavailable")
	}
	defer file.Close()
	// Fetch after opening the input. Active writers can advance the witness and must be quiesced for a latest-history claim.
	head, e := client.Head()
	if e != nil {
		return e
	}
	var previous *auditlog.Checkpoint
	if *previousPath != "" {
		b, err := privatefile.Read(*previousPath)
		if err != nil {
			return fmt.Errorf("retained observer checkpoint unavailable")
		}
		previous = new(auditlog.Checkpoint)
		if err = auditlog.Decode(bytes.NewReader(b), previous); err != nil {
			return err
		}
		if err = client.VerifyRetained(*previous); err != nil {
			return err
		}
	}
	sequence, baseline, e := auditlog.VerifyExportDetailed(file, head, previous)
	if e != nil {
		return e
	}
	if *checkpointOutput != "" {
		b, err := json.Marshal(head)
		if err != nil {
			return err
		}
		if err = privatefile.Write(*checkpointOutput, append(b, '\n')); err != nil {
			return err
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"verdict": "PASS", "profile": auditlog.Profile, "through_sequence": sequence, "fresh_witness_head": true, "ownership_assurance": "operator_assessed", "legacy_baseline_records": baseline, "historical_execution_assurance": "baseline records were not witnessed at original execution time"})
}
