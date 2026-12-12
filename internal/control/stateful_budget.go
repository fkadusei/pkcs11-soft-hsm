package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"time"
)

// Thresholds are counts of remaining signatures, not counts of confirmed
// signatures. A reservation with an uncertain outcome has already been spent.
type StatefulBudgetPolicy struct {
	LMSWarning   uint64 `json:"lms_warning"`
	LMSCritical  uint64 `json:"lms_critical"`
	XMSSWarning  uint64 `json:"xmss_warning"`
	XMSSCritical uint64 `json:"xmss_critical"`
}

type StatefulBudgetKey struct {
	ID                  string `json:"id"`
	Token               string `json:"token"`
	Algorithm           string `json:"algorithm"`
	Capacity            uint64 `json:"capacity"`
	NextIndex           uint64 `json:"next_index"`
	RemainingSignatures uint64 `json:"remaining_signatures"`
	Retired             bool   `json:"retired"`
	State               string `json:"state"`
}

type StatefulBudgetReport struct {
	Version     int                  `json:"version"`
	Enabled     bool                 `json:"enabled"`
	GeneratedAt string               `json:"generated_at"`
	Policy      StatefulBudgetPolicy `json:"policy"`
	Keys        []StatefulBudgetKey  `json:"keys"`
	Attention   int                  `json:"attention"`
	Scope       string               `json:"scope"`
}

func DefaultStatefulBudgetPolicy() StatefulBudgetPolicy {
	return StatefulBudgetPolicy{LMSWarning: 8, LMSCritical: 4, XMSSWarning: 128, XMSSCritical: 64}
}

func (p StatefulBudgetPolicy) validate() error {
	if p.LMSCritical < 1 || p.LMSCritical >= p.LMSWarning || p.LMSWarning >= 32 ||
		p.XMSSCritical < 1 || p.XMSSCritical >= p.XMSSWarning || p.XMSSWarning >= 1024 {
		return errors.New("each critical threshold must be positive and below its warning threshold; warnings must be below key capacity")
	}
	return nil
}

func (s *Store) statefulBudgetPolicyLocked() (StatefulBudgetPolicy, error) {
	p := DefaultStatefulBudgetPolicy()
	var raw string
	err := s.DB.QueryRow("SELECT value FROM settings WHERE name='stateful_budget_policy'").Scan(&raw)
	if err == sql.ErrNoRows {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal([]byte(raw), &p); err != nil {
		return p, err
	}
	return p, p.validate()
}

func (s *Store) SetStatefulBudgetPolicy(p StatefulBudgetPolicy) error {
	if err := p.validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stateful {
		return errors.New("stateful signing profile is not enabled")
	}
	if s.Faults.AuditUnavailable || s.AuditIntegrity()["integrity"] != "verified" {
		return errors.New("witnessed signing authority unavailable")
	}
	return s.SaveSetting("stateful_budget_policy", p)
}

func (s *Store) StatefulBudgets() (StatefulBudgetReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	report := StatefulBudgetReport{Version: 1, Enabled: s.stateful,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Policy:      DefaultStatefulBudgetPolicy(), Keys: []StatefulBudgetKey{},
		Scope: "witnessed registration and reservation history; token object presence requires PIN-protected inventory"}
	if !s.stateful {
		return report, nil
	}
	if s.Faults.AuditUnavailable || s.AuditIntegrity()["integrity"] != "verified" {
		return report, errors.New("witnessed signing authority unavailable")
	}
	p, err := s.statefulBudgetPolicyLocked()
	if err != nil {
		return report, err
	}
	report.Policy = p
	keys, err := s.readStatefulKeys()
	if err != nil {
		return report, err
	}
	for _, key := range keys {
		remaining := key.Capacity - key.Next
		state := "healthy"
		warning, critical := p.LMSWarning, p.LMSCritical
		if key.Algorithm == "XMSS" {
			warning, critical = p.XMSSWarning, p.XMSSCritical
		}
		switch {
		case key.Retired:
			remaining, state = 0, "retired"
		case remaining == 0:
			state = "exhausted"
		case remaining <= critical:
			state = "critical"
		case remaining <= warning:
			state = "warning"
		}
		if state == "warning" || state == "critical" || state == "exhausted" {
			report.Attention++
		}
		report.Keys = append(report.Keys, StatefulBudgetKey{ID: key.ID, Token: key.Token,
			Algorithm: key.Algorithm, Capacity: key.Capacity, NextIndex: key.Next,
			RemainingSignatures: remaining, Retired: key.Retired, State: state})
	}
	sort.Slice(report.Keys, func(i, j int) bool {
		a, b := report.Keys[i], report.Keys[j]
		if a.Token != b.Token {
			return a.Token < b.Token
		}
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		return a.ID < b.ID
	})
	return report, nil
}
