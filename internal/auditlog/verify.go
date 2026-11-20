package auditlog

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// VerifyExport requires a fresh, independently obtained witness head for completeness.
// An archived signed receipt alone cannot establish that a file is the latest history.
func VerifyExport(reader io.Reader, expected Checkpoint) (int64, error) {
	return VerifyExportWithAnchor(reader, expected, nil)
}

// A retained checkpoint detects a witness/HSM rollback or fork relative to an earlier observation.
func VerifyExportWithAnchor(reader io.Reader, expected Checkpoint, previous *Checkpoint) (int64, error) {
	sequence, _, e := VerifyExportDetailed(reader, expected, previous)
	return sequence, e
}
func VerifyExportDetailed(reader io.Reader, expected Checkpoint, previous *Checkpoint) (int64, int64, error) {
	var baseline int64
	if previous != nil && (previous.Stream != expected.Stream || previous.Sequence > expected.Sequence) {
		return 0, 0, errors.New("witness is behind the retained observer checkpoint")
	}
	if previous != nil && previous.Sequence == 0 && previous.Head != Zero {
		return 0, 0, errors.New("invalid retained genesis checkpoint")
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 8192), 1<<20)
	sequence, head := int64(0), Zero
	for scanner.Scan() {
		var record Record
		if e := Decode(bytes.NewReader(scanner.Bytes()), &record); e != nil {
			return sequence, baseline, e
		}
		if e := record.Validate(expected.Stream, sequence+1, head); e != nil {
			return sequence, baseline, e
		}
		sequence, head = record.Sequence, record.Hash
		if record.Kind == "baseline" {
			baseline++
		}
		if previous != nil && sequence == previous.Sequence && head != previous.Head {
			return sequence, baseline, errors.New("audit history forks from retained observer checkpoint")
		}
	}
	if e := scanner.Err(); e != nil {
		return sequence, baseline, errors.New("audit export read or record size failure")
	}
	if sequence != expected.Sequence || head != expected.Head {
		return sequence, baseline, errors.New("audit export differs from fresh witness head; quiesce writers and export again")
	}
	return sequence, baseline, nil
}
