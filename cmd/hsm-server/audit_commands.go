package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"example.com/soft-hsm/internal/auditlog"
	"example.com/soft-hsm/internal/control"
	"example.com/soft-hsm/internal/privatefile"
)

func auditCommand(command string, args []string) error {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	data := fs.String("data-dir", "/data", "stopped existing data directory")
	configFile := fs.String("witness-config", os.Getenv("HSM_AUDIT_WITNESS_CONFIG"), "original private witness configuration")
	output := fs.String("output", "", "new private plan, receipt or metadata output")
	planFile := fs.String("plan-file", "", "reviewed private enrollment plan")
	target := fs.String("target-dir", "", "pending recovered store")
	partition := fs.String("partition", "", "explicit original P1 partition ID for recovery resumption")
	partitionUID := fs.String("partition-uid", "", "explicit original immutable P1 UID")
	credential := fs.String("credential-output", "", "private saved access output, outside recovered data")
	confirm := fs.String("confirm", "", "explicit enrollment or recovery confirmation")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *configFile == "" {
		return errors.New("explicit witness configuration required")
	}
	config, e := auditlog.ReadConfig(*configFile)
	if e != nil {
		return e
	}
	if command == "audit-export" {
		if *output == "" {
			return errors.New("new private journal output required")
		}
		return control.ExportOfflineAudit(*data, *output, config)
	}
	if command == "platform-restore-resume" {
		if *confirm != "RESUME_WITNESSED_RECOVERY" {
			return errors.New("confirm must equal RESUME_WITNESSED_RECOVERY")
		}
		var receipt control.PlatformReceipt
		var e error
		if *partition != "" || *partitionUID != "" {
			receipt, e = control.ResumeWitnessedPartition(*target, *credential, config, *partition, *partitionUID)
		} else {
			receipt, e = control.ResumeWitnessedPlatform(*target, *credential, config)
		}
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(receipt)
	}
	if *output == "" {
		return errors.New("new private plan or receipt output required")
	}
	if e = privatefile.Available(*output); e != nil {
		return e
	}
	if command == "audit-inspect" {
		plan, e := control.InspectAuditEnrollment(*data, config)
		if e != nil {
			return e
		}
		raw, _ := json.MarshalIndent(plan, "", "  ")
		if e = privatefile.Write(*output, append(raw, '\n')); e != nil {
			return e
		}
		fmt.Println("Enrollment plan saved privately. Review its audit boundary, digest, stream and public pin before enrollment.")
		return nil
	}
	if command != "audit-enroll" || *confirm != "ENROLL_WITNESSED_AUDIT" {
		return errors.New("explicit ENROLL_WITNESSED_AUDIT confirmation required")
	}
	raw, e := privatefile.Read(*planFile)
	if e != nil {
		return e
	}
	var plan control.AuditEnrollmentPlan
	if e = auditlog.Decode(bytes.NewReader(raw), &plan); e != nil {
		return e
	}
	receipt, e := control.EnrollAudit(*data, config, plan)
	if e != nil {
		return e
	}
	raw, _ = json.MarshalIndent(receipt, "", "  ")
	if e = privatefile.Write(*output, append(raw, '\n')); e != nil {
		return e
	}
	fmt.Println("Enrollment verified. Legacy baseline remains labelled unwitnessed at original execution. Retain the original witness configuration.")
	return nil
}
