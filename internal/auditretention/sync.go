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
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Health struct {
	Version          int       `json:"version"`
	StaleSeconds     int       `json:"stale_seconds"`
	MaxLagRecords    int64     `json:"max_lag_records"`
	Ready            bool      `json:"ready"`
	LastAttempt      time.Time `json:"last_attempt"`
	LastSuccess      time.Time `json:"last_success"`
	RetainedSequence int64     `json:"retained_sequence"`
	ObservedSequence int64     `json:"observed_witness_sequence"`
	LagRecords       int64     `json:"lag_records"`
	StorageBytes     int64     `json:"storage_bytes"`
	MaxBytes         int64     `json:"max_bytes"`
	Failure          string    `json:"failure,omitempty"`
	Alerts           []string  `json:"alerts"`
}

func (h Health) Current(now time.Time) Health {
	h.evaluate(Config{StaleSeconds: h.StaleSeconds, MaxLagRecords: h.MaxLagRecords}, now)
	return h
}
func (h *Health) evaluate(cfg Config, now time.Time) {
	h.StaleSeconds = cfg.StaleSeconds
	h.MaxLagRecords = cfg.MaxLagRecords
	h.Alerts = []string{}
	if h.Failure != "" {
		h.Alerts = append(h.Alerts, h.Failure)
	}
	if h.LastSuccess.IsZero() || now.Sub(h.LastSuccess) > time.Duration(cfg.StaleSeconds)*time.Second {
		h.Alerts = append(h.Alerts, "stale_evidence")
	}
	if h.LastSuccess.After(now.Add(5 * time.Second)) {
		h.Alerts = append(h.Alerts, "clock_anomaly")
	}
	if h.LagRecords > cfg.MaxLagRecords {
		h.Alerts = append(h.Alerts, "journal_lag")
	}
	if h.MaxBytes > 0 && h.StorageBytes >= h.MaxBytes*85/100 {
		h.Alerts = append(h.Alerts, "storage_pressure")
	}
	h.Ready = len(h.Alerts) == 0
}
func (c *Collector) failure(cfg Config, h Health, code string) (Health, error) {
	h.Failure = code
	h.evaluate(cfg, time.Now())
	if c.saveHealth(h) != nil {
		h.Failure = "storage_failure"
		h.evaluate(cfg, time.Now())
	}
	return h, errors.New(code)
}
func (c *Collector) Sync(ctx context.Context, cfg Config) (Health, error) {
	cfg, e := cfg.normalized()
	if e != nil {
		return Health{Version: 1, Alerts: []string{"configuration_error"}, Failure: "configuration_error"}, errors.New("configuration_error")
	}
	h, _ := Status(c.directory, cfg)
	h.Version = 1
	h.LastAttempt = time.Now().UTC()
	h.Failure = ""
	h.MaxBytes = cfg.MaxBytes
	if info, e := os.Stat(filepath.Join(c.directory, "journal.sqlite")); e == nil {
		h.StorageBytes = info.Size()
	}
	wc, e := auditlog.ReadConfig(cfg.WitnessConfig)
	if e != nil {
		return c.failure(cfg, h, "configuration_error")
	}
	if wc.Stream != c.stream || wc.PublicKey != c.pin {
		return c.failure(cfg, h, "integrity_error")
	}
	client, e := auditlog.NewClient(*wc)
	if e != nil {
		return c.failure(cfg, h, "witness_unavailable")
	}
	prior, e := c.verify(client)
	if e != nil {
		return c.failure(cfg, h, "integrity_error")
	}
	h.RetainedSequence = prior.Sequence
	head, e := client.Head()
	if e != nil {
		return c.failure(cfg, h, "witness_unavailable")
	}
	h.ObservedSequence = head.Sequence
	h.LagRecords = head.Sequence - prior.Sequence
	if head.Sequence < prior.Sequence || head.Sequence == prior.Sequence && head.Head != prior.Head {
		return c.failure(cfg, h, "integrity_error")
	}
	if head.Sequence-prior.Sequence > 100000 {
		return c.failure(cfg, h, "catchup_budget_exceeded")
	}
	source, e := cfg.sourceClient()
	if e != nil {
		return c.failure(cfg, h, "configuration_error")
	}
	defer source.CloseIdleConnections()
	credential, e := sourceSecret(cfg.CredentialFile)
	if e != nil {
		return c.failure(cfg, h, "source_authentication")
	}
	// SQLite's page limit and full-sync transaction bound committed custody. On
	// any error the entire new batch is rolled back; the prior checkpoint survives.
	var pageSize int64
	if e = c.db.QueryRow("PRAGMA page_size").Scan(&pageSize); e != nil {
		return c.failure(cfg, h, "storage_failure")
	}
	if _, e = c.db.Exec(fmt.Sprintf("PRAGMA max_page_count=%d", cfg.MaxBytes/pageSize)); e != nil {
		return c.failure(cfg, h, "storage_failure")
	}
	tx, e := c.db.Begin()
	if e != nil {
		return c.failure(cfg, h, "storage_failure")
	}
	defer tx.Rollback()
	fail := func(code string) (Health, error) { tx.Rollback(); return c.failure(cfg, h, code) }
	cursor, hash := prior.Sequence, prior.Head
	var bytesRead int64
	for first := true; first || cursor < head.Sequence; first = false {
		request, e := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(cfg.SourceURL, "/")+fmt.Sprintf("/api/v1/audit/records?after=%d&through=%d", cursor, head.Sequence), nil)
		if e != nil {
			return fail("configuration_error")
		}
		request.Header.Set("Authorization", "Bearer "+credential)
		response, e := source.Do(request)
		if e != nil {
			return fail("source_unavailable")
		}
		if response.StatusCode != 200 {
			response.Body.Close()
			code := "source_history_unavailable"
			if response.StatusCode == 401 || response.StatusCode == 403 {
				code = "source_authentication"
			}
			return fail(code)
		}
		if strings.Split(response.Header.Get("Content-Type"), ";")[0] != "application/json" {
			response.Body.Close()
			return fail("integrity_error")
		}
		raw, e := io.ReadAll(io.LimitReader(response.Body, auditlog.PageBytes+1))
		response.Body.Close()
		bytesRead += int64(len(raw))
		if e != nil || len(raw) > auditlog.PageBytes || bytesRead > 64<<20 {
			return fail("transport_budget_exceeded")
		}
		var page auditlog.Page
		if auditlog.Decode(bytes.NewReader(raw), &page) != nil || page.Version != 1 || page.Profile != auditlog.Profile || page.Stream != c.stream || page.After != cursor || page.Through != head.Sequence || (len(page.Records) == 0 && cursor < head.Sequence) || len(page.Records) > auditlog.PageSize || page.Next != cursor+int64(len(page.Records)) || page.Next > head.Sequence {
			return fail("integrity_error")
		}
		if len(page.Records) == 0 {
			break
		}
		for _, record := range page.Records {
			if record.Validate(c.stream, cursor+1, hash) != nil {
				return fail("integrity_error")
			}
			encoded, e := json.Marshal(record)
			if e != nil || len(encoded) > 16384 {
				return fail("integrity_error")
			}
			if _, e = tx.Exec("INSERT INTO records VALUES(?,?)", record.Sequence, string(encoded)); e != nil {
				return fail("storage_failure")
			}
			cursor, hash = record.Sequence, record.Hash
		}
	}
	if hash != head.Head {
		return fail("integrity_error")
	}
	raw, _ := json.Marshal(head)
	if _, e = tx.Exec("UPDATE binding SET checkpoint=? WHERE id=1", string(raw)); e != nil {
		return fail("storage_failure")
	}
	var pages int64
	if e = tx.QueryRow("PRAGMA page_count").Scan(&pages); e != nil {
		return fail("storage_failure")
	}
	if pages*pageSize > cfg.MaxBytes {
		return fail("capacity_exceeded")
	}
	if e = tx.Commit(); e != nil {
		return c.failure(cfg, h, "storage_failure")
	}
	h.RetainedSequence = head.Sequence
	h.StorageBytes = pages * pageSize
	observed, e := client.Head()
	if e != nil {
		return c.failure(cfg, h, "witness_unavailable")
	}
	if observed.Sequence < head.Sequence || observed.Sequence == head.Sequence && observed.Head != head.Head {
		return c.failure(cfg, h, "integrity_error")
	}
	h.ObservedSequence = observed.Sequence
	h.LagRecords = observed.Sequence - head.Sequence
	h.LastSuccess = time.Now().UTC()
	h.evaluate(cfg, time.Now())
	if e = c.saveHealth(h); e != nil {
		h.Failure = "storage_failure"
		h.evaluate(cfg, time.Now())
		return h, errors.New("storage_failure")
	}
	return h, nil
}
