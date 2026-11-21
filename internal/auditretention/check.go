package auditretention

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"example.com/soft-hsm/internal/auditlog"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Check authenticates metadata-only reads without opening/creating a custody
// database or committing a witness link. Metadata GETs retain normal source audit.
func Check(ctx context.Context, cfg Config, unbound bool) (map[string]any, error) {
	cfg, e := cfg.normalized()
	if e != nil {
		return nil, e
	}
	wc, e := auditlog.ReadConfig(cfg.WitnessConfig)
	if e != nil {
		return nil, e
	}
	witness, e := auditlog.NewClient(*wc)
	if e != nil {
		return nil, e
	}
	source, e := cfg.sourceClient()
	if e != nil {
		return nil, e
	}
	defer source.CloseIdleConnections()
	secret, e := sourceSecret(cfg.CredentialFile)
	if e != nil {
		return nil, e
	}
	get := func(path string, out any) error {
		request, e := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(cfg.SourceURL, "/")+path, nil)
		if e != nil {
			return errors.New("invalid readiness request")
		}
		request.Header.Set("Authorization", "Bearer "+secret)
		response, e := source.Do(request)
		if e != nil {
			return errors.New("collector source unavailable")
		}
		defer response.Body.Close()
		if response.StatusCode != 200 {
			return errors.New("collector source authentication or range unavailable")
		}
		raw, e := io.ReadAll(io.LimitReader(response.Body, auditlog.PageBytes+1))
		if e != nil || len(raw) > auditlog.PageBytes {
			return errors.New("collector readiness response invalid")
		}
		if json.Unmarshal(raw, out) != nil {
			return errors.New("collector readiness JSON invalid")
		}
		return nil
	}
	var credential struct {
		Role    string `json:"role"`
		Expires *int64 `json:"expires_at"`
		Status  string `json:"status"`
	}
	if e = get("/api/v1/credentials", &credential); e != nil {
		return nil, e
	}
	if credential.Role != "auditor" || credential.Expires == nil || *credential.Expires <= time.Now().Unix() || credential.Status != "active" {
		return nil, errors.New("collector requires active finite auditor access")
	}
	head, e := witness.Head()
	if e != nil {
		return nil, e
	}
	result := map[string]any{"version": 1, "verdict": "PASS", "credentials_valid": true, "fresh_witness_head": true, "public_key": wc.PublicKey, "checkpoint": head, "source_prefix_verified": false, "enrollment_pending": unbound}
	if unbound {
		return result, nil
	}
	after := head.Sequence
	if after > 0 {
		after--
	}
	var page auditlog.Page
	if e = get(fmt.Sprintf("/api/v1/audit/records?after=%d&through=%d", after, head.Sequence), &page); e != nil {
		return nil, e
	}
	if page.Version != 1 || page.Profile != auditlog.Profile || page.Stream != wc.Stream || page.After != after || page.Through != head.Sequence || page.Next != head.Sequence || len(page.Records) != int(head.Sequence-after) {
		return nil, errors.New("collector source prefix differs from witness")
	}
	if head.Sequence > 0 {
		record := page.Records[0]
		encoded, _ := json.Marshal(record)
		var canonical auditlog.Record
		if auditlog.Decode(bytes.NewReader(encoded), &canonical) != nil || canonical.Validate(wc.Stream, head.Sequence, canonical.Previous) != nil || canonical.Hash != head.Head {
			return nil, errors.New("collector source history differs from witness")
		}
	}
	result["source_prefix_verified"] = true
	return result, nil
}
