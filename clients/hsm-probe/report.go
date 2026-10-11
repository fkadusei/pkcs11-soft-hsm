package main

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Independent wire types: no import of server, PKCS#11 or cryptographic-engine code.
// Only documented metadata fields are retained; unknown fields are never exported.
type Mechanism struct {
	ID      uint64 `json:"id"`
	Hex     string `json:"hex"`
	Name    string `json:"name"`
	PKCS11  string `json:"pkcs11"`
	Family  string `json:"family"`
	Profile string `json:"profile"`
}
type Capability struct {
	Mechanism
	Min        uint64   `json:"engine_min_key_size"`
	Max        uint64   `json:"engine_max_key_size"`
	Operations []string `json:"operations"`
}
type Key struct {
	ID           string `json:"id"`
	Label        string `json:"label"`
	Class        string `json:"class"`
	Type         uint64 `json:"type"`
	Algorithm    string `json:"algorithm,omitempty"`
	Bits         uint64 `json:"bits,omitempty"`
	Curve        string `json:"curve,omitempty"`
	ParameterSet string `json:"parameter_set,omitempty"`
	Sensitive    bool   `json:"sensitive"`
	Extractable  bool   `json:"extractable"`
	Token        bool   `json:"token"`
}
type Token struct {
	Serial      string       `json:"serial"`
	Label       string       `json:"label"`
	Initialized bool         `json:"initialized"`
	Flags       uint64       `json:"flags"`
	Mechanisms  []Capability `json:"mechanisms"`
	Keys        []Key        `json:"keys"`
	Scope       string       `json:"inventory_scope"`
}
type KeyCount struct {
	Token        string `json:"token"`
	Type         uint64 `json:"type"`
	Algorithm    string `json:"algorithm"`
	Class        string `json:"class"`
	Bits         uint64 `json:"bits,omitempty"`
	Curve        string `json:"curve,omitempty"`
	ParameterSet string `json:"parameter_set,omitempty"`
	Objects      int64  `json:"objects"`
}
type Usage struct {
	Mechanism
	Token          string `json:"token"`
	Function       string `json:"function"`
	Confirmed      int64  `json:"confirmed_executions"`
	Inferred       int64  `json:"legacy_inferred_executions"`
	Unclassified   int64  `json:"historical_unclassified_calls"`
	Queries        int64  `json:"buffer_queries"`
	Denied         int64  `json:"denied_calls"`
	Failed         int64  `json:"failed_calls"`
	Unresolved     int64  `json:"unresolved_calls"`
	LastSuccessful string `json:"last_successful_call"`
}
type UsageReport struct {
	ThroughID int64   `json:"through_audit_id"`
	Retained  int64   `json:"retained_records"`
	From      string  `json:"first_record_at"`
	To        string  `json:"last_record_at"`
	Entries   []Usage `json:"entries"`
}
type Report struct {
	Version   int         `json:"version"`
	Generated string      `json:"generated_at"`
	Engine    string      `json:"engine"`
	Tokens    []Token     `json:"tokens"`
	Policy    []Mechanism `json:"policy_mechanisms"`
	KeyTypes  []KeyCount  `json:"key_types"`
	Usage     UsageReport `json:"usage"`
	Notes     []string    `json:"notes"`
}
type Result struct {
	ClientVersion    string `json:"client_version"`
	Target           string `json:"target"`
	CollectedAt      string `json:"collected_at"`
	InventoryRequest string `json:"inventory_request"`
	SelectedToken    string `json:"selected_token,omitempty"`
	Report           Report `json:"report"`
}

func (r Report) validate(selected string) error {
	if r.Version != 1 {
		return fmt.Errorf("unsupported report version %d (expected 1)", r.Version)
	}
	if _, e := time.Parse(time.RFC3339Nano, r.Generated); e != nil || r.Engine == "" {
		return fmt.Errorf("missing or invalid report identity/timestamp")
	}
	if r.Tokens == nil || r.Policy == nil || r.KeyTypes == nil || r.Usage.Entries == nil || len(r.Notes) == 0 {
		return fmt.Errorf("incomplete report: required collections or boundaries are missing")
	}
	if r.Usage.Retained < 0 || r.Usage.ThroughID < 0 {
		return fmt.Errorf("invalid audit coverage")
	}
	found := selected == ""
	known := map[string]bool{}
	for _, t := range r.Tokens {
		if t.Serial == "" || t.Scope == "" || t.Mechanisms == nil || t.Keys == nil || known[t.Serial] {
			return fmt.Errorf("missing or duplicate token metadata/scope")
		}
		known[t.Serial] = true
		if t.Serial == selected {
			found = true
			if !strings.HasPrefix(t.Scope, "authenticated") {
				return fmt.Errorf("selected token was not returned with authenticated inventory scope")
			}
		}
		for _, k := range t.Keys {
			if t.Serial != selected && k.Class != "public" {
				return fmt.Errorf("response exceeds the requested public inventory scope")
			}
		}
	}
	if !found {
		return fmt.Errorf("selected token is absent from report")
	}
	for _, k := range r.KeyTypes {
		if !known[k.Token] || k.Algorithm == "" || k.Objects < 0 || (k.Class != "public" && k.Class != "private" && k.Class != "secret") {
			return fmt.Errorf("invalid key-type metadata")
		}
		if k.Token != selected && k.Class != "public" {
			return fmt.Errorf("key-type counts exceed requested inventory scope")
		}
	}
	for _, u := range r.Usage.Entries {
		if u.Name == "" || u.Function == "" || u.Inferred > u.Confirmed {
			return fmt.Errorf("incomplete or inconsistent usage evidence")
		}
		for _, n := range []int64{u.Confirmed, u.Inferred, u.Unclassified, u.Queries, u.Denied, u.Failed, u.Unresolved} {
			if n < 0 {
				return fmt.Errorf("negative evidence count")
			}
		}
	}
	return nil
}
func plain(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, value)
}
func mechanismName(m Mechanism) string {
	if m.Name != "" {
		return plain(m.Name)
	}
	return fmt.Sprintf("Unknown mechanism (0x%08X)", m.ID)
}
func textReport(w io.Writer, result Result) error {
	r := result.Report
	fmt.Fprintf(w, "External HSM probe %s\nTarget: %s\nSnapshot: %s · %s\n", result.ClientVersion, result.Target, r.Generated, plain(r.Engine))
	fmt.Fprintln(w, "Supported algorithms (live gateway discovery, policy-filtered):")
	if len(r.Tokens) == 0 {
		fmt.Fprintln(w, "  No initialized tokens were returned; capabilities were not established.")
	}
	for _, t := range r.Tokens {
		fmt.Fprintf(w, "  %s [%s]\n", plain(t.Label), plain(t.Serial))
		for _, m := range t.Mechanisms {
			fmt.Fprintf(w, "    %s · %s · %s\n", mechanismName(m.Mechanism), plain(m.PKCS11), plain(strings.Join(m.Operations, ", ")))
		}
		fmt.Fprintf(w, "    Inventory scope: %s\n", plain(t.Scope))
	}
	fmt.Fprintln(w, "Existing visible key objects:")
	if len(r.KeyTypes) == 0 {
		fmt.Fprintln(w, "  None visible in the reported scopes; uninspected private/secret keys remain unknown.")
	}
	for _, k := range r.KeyTypes {
		parameters := ""
		if k.ParameterSet != "" {
			parameters = "-" + plain(k.ParameterSet)
		} else if k.Curve != "" {
			parameters = " " + plain(k.Curve)
		} else if k.Bits > 0 {
			parameters = fmt.Sprintf(" %d bits", k.Bits)
		}
		fmt.Fprintf(w, "  %s · %s%s · %s · %d object(s)\n", plain(k.Token), plain(k.Algorithm), parameters, plain(k.Class), k.Objects)
	}
	fmt.Fprintf(w, "Usage across %d retained audit records (through ID %d):\n", r.Usage.Retained, r.Usage.ThroughID)
	entries := append([]Usage(nil), r.Usage.Entries...)
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Function != b.Function {
			return a.Function < b.Function
		}
		return a.Token < b.Token
	})
	if len(entries) == 0 {
		fmt.Fprintln(w, "  No matching evidence in retained history; this does not prove an algorithm was never used.")
	}
	for _, u := range entries {
		fmt.Fprintf(w, "  %s · %s · %s: %d confirmed (%d legacy inferred), %d historical unclassified, %d queries, %d denied, %d failed, %d unresolved\n", plain(u.Token), mechanismName(u.Mechanism), plain(u.Function), u.Confirmed, u.Inferred, u.Unclassified, u.Queries, u.Denied, u.Failed, u.Unresolved)
	}
	fmt.Fprintln(w, "Report boundaries:")
	for _, note := range r.Notes {
		fmt.Fprintln(w, "  "+plain(note))
	}
	return nil
}
