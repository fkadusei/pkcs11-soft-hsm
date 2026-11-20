package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"example.com/soft-hsm/internal/p11"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

type AlgorithmUsage struct {
	p11.MechanismDescription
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
	ThroughID int64            `json:"through_audit_id"`
	Retained  int64            `json:"retained_records"`
	From      string           `json:"first_record_at"`
	To        string           `json:"last_record_at"`
	Entries   []AlgorithmUsage `json:"entries"`
}
type KeyCount struct {
	Token        string `json:"token"`
	Type         uint   `json:"type"`
	Algorithm    string `json:"algorithm"`
	Class        string `json:"class"`
	Bits         uint   `json:"bits,omitempty"`
	Curve        string `json:"curve,omitempty"`
	ParameterSet string `json:"parameter_set,omitempty"`
	Objects      int    `json:"objects"`
}
type ProbeReport struct {
	Version   int                        `json:"version"`
	Generated string                     `json:"generated_at"`
	Engine    string                     `json:"engine"`
	Tokens    []p11.DiscoveryToken       `json:"tokens"`
	Policy    []p11.MechanismDescription `json:"policy_mechanisms"`
	KeyTypes  []KeyCount                 `json:"key_types"`
	Usage     UsageReport                `json:"usage"`
	Notes     []string                   `json:"notes"`
}

// Only final/single-part operations and key creation with a mechanism are evidence
// candidates. Initialization, lookup, login, management reads and RNG have no
// unambiguous algorithm-execution interpretation in this report.
var usageFunctions = []string{"C_GenerateKeyPair", "C_GenerateKey", "C_DeriveKey", "C_UnwrapKey", "C_WrapKey", "C_Sign", "C_SignFinal", "C_Verify", "C_VerifyFinal", "C_Encrypt", "C_EncryptFinal", "C_Decrypt", "C_DecryptFinal", "C_Digest", "C_DigestFinal", "C_EncapsulateKey", "C_DecapsulateKey"}

func legacyDefinite(fn string) bool {
	switch fn {
	case "C_GenerateKeyPair", "C_GenerateKey", "C_DeriveKey", "C_UnwrapKey", "C_DecapsulateKey", "C_Verify", "C_VerifyFinal":
		return true
	}
	return false
}
func (s *Store) AlgorithmUsage() (UsageReport, error) {
	return s.algorithmUsage(context.Background(), 0)
}
func (s *Store) algorithmUsage(ctx context.Context, maximum int) (UsageReport, error) {
	out := UsageReport{Entries: []AlgorithmUsage{}}
	if err := s.DB.QueryRowContext(ctx, "SELECT COALESCE(MAX(id),0),COUNT(*),COALESCE((SELECT at FROM audit ORDER BY id LIMIT 1),''),COALESCE((SELECT at FROM audit ORDER BY id DESC LIMIT 1),'') FROM audit").Scan(&out.ThroughID, &out.Retained, &out.From, &out.To); err != nil {
		return out, err
	}
	placeholders := make([]string, len(usageFunctions))
	args := []any{out.ThroughID}
	for i, fn := range usageFunctions {
		placeholders[i] = "?"
		args = append(args, fn)
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT token,function,mechanism,status,rv,executed,COUNT(*),MAX(at) FROM audit WHERE id<=? AND function IN ("+strings.Join(placeholders, ",")+") GROUP BY token,function,mechanism,status,rv,executed ORDER BY token,mechanism,function", args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	byKey := map[string]int{}
	for rows.Next() {
		if maximum > 0 && len(out.Entries) >= maximum {
			return out, fmt.Errorf("scanner usage group budget exceeded")
		}
		var token, fn, status, at string
		var mechanism, rv uint64
		var executed sql.NullBool
		var count int64
		if err = rows.Scan(&token, &fn, &mechanism, &status, &rv, &executed, &count, &at); err != nil {
			return out, err
		}
		key := fmt.Sprintf("%s/%s/%d", token, fn, mechanism)
		index, ok := byKey[key]
		if !ok {
			index = len(out.Entries)
			byKey[key] = index
			out.Entries = append(out.Entries, AlgorithmUsage{MechanismDescription: p11.DescribeMechanism(mechanism), Token: token, Function: fn})
		}
		u := &out.Entries[index]
		switch {
		case status == "denied":
			u.Denied += count
		case status != "completed":
			u.Unresolved += count
		case rv != 0:
			u.Failed += count
		case executed.Valid && executed.Bool:
			u.Confirmed += count
		case executed.Valid:
			u.Queries += count
		case legacyDefinite(fn):
			u.Confirmed += count
			u.Inferred += count
		default:
			u.Unclassified += count
		}
		if status == "completed" && rv == 0 && at > u.LastSuccessful {
			u.LastSuccessful = at
		}
	}
	return out, rows.Err()
}
func keyCounts(tokens []p11.DiscoveryToken) []KeyCount {
	out := []KeyCount{}
	byKey := map[string]int{}
	for _, token := range tokens {
		for _, k := range token.Keys {
			if k.Class != "public" && k.Class != "private" && k.Class != "secret" {
				continue
			}
			key := fmt.Sprintf("%s/%d/%s/%d/%s/%s", token.Serial, k.Type, k.Class, k.Bits, k.Curve, k.ParameterSet)
			index, ok := byKey[key]
			if !ok {
				index = len(out)
				byKey[key] = index
				out = append(out, KeyCount{Token: token.Serial, Type: k.Type, Algorithm: p11.KeyTypeName(k.Type), Class: k.Class, Bits: k.Bits, Curve: k.Curve, ParameterSet: k.ParameterSet})
			}
			out[index].Objects++
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return fmt.Sprintf("%s/%s/%s/%s/%d", a.Token, a.Algorithm, a.Class, a.ParameterSet, a.Bits) < fmt.Sprintf("%s/%s/%s/%s/%d", b.Token, b.Algorithm, b.Class, b.ParameterSet, b.Bits)
	})
	return out
}
func (s *Server) probe(w http.ResponseWriter, r *http.Request, principal Principal) {
	s.probeLimited(w, r, principal, false)
}
func (s *Server) probeLimited(w http.ResponseWriter, r *http.Request, principal Principal, limited bool) {
	var input struct {
		Token string `json:"token"`
		PIN   string `json:"pin"`
	}
	if r.Method == "POST" {
		if !decode(w, r, &input) {
			return
		}
		if input.Token == "" || input.PIN == "" {
			bad(w, 400, "token and normal-user PIN required")
			return
		}
	}
	if limited {
		for !s.runMu.TryLock() {
			select {
			case <-r.Context().Done():
				bad(w, 503, "scanner probe deadline exceeded")
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	} else {
		s.runMu.Lock()
	}
	defer s.runMu.Unlock()
	maximum := 0
	if limited {
		maximum = 5000
	}
	usage, err := s.Store.algorithmUsage(r.Context(), maximum)
	if err != nil {
		bad(w, 503, "audit history unavailable")
		return
	}
	var data json.RawMessage
	if limited {
		data, err = runWorkerBounded(r.Context(), p11.Request{Action: "probe"}, "", 35*time.Second, &principal, 8<<20)
	} else {
		data, err = runWorkerAs(p11.Request{Action: "probe"}, "", 45*time.Second, &principal)
	}
	if err != nil {
		bad(w, 422, err.Error())
		return
	}
	tokens := []p11.DiscoveryToken{}
	if err = json.Unmarshal(data, &tokens); err != nil {
		bad(w, 503, "invalid discovery report")
		return
	}
	if input.Token != "" {
		index := -1
		for i, t := range tokens {
			if t.Serial == input.Token {
				index = i
				break
			}
		}
		if index < 0 {
			bad(w, 422, "initialized token not found")
			return
		}
		inventory, e := runWorkerAs(p11.Request{Action: "inventory", Token: input.Token, PIN: input.PIN}, "", 45*time.Second, &principal)
		input.PIN = ""
		if e != nil {
			bad(w, 422, e.Error())
			return
		}
		if json.Unmarshal(inventory, &tokens[index].Keys) != nil {
			bad(w, 503, "invalid key inventory")
			return
		}
		tokens[index].InventoryScope = "authenticated token objects; private and secret key metadata included"
	}
	s.Store.mu.Lock()
	policy := append([]uint64(nil), s.Store.Policy.Mechanisms...)
	s.Store.mu.Unlock()
	sort.Slice(policy, func(i, j int) bool { return policy[i] < policy[j] })
	named := []p11.MechanismDescription{}
	for _, m := range policy {
		named = append(named, p11.DescribeMechanism(m))
	}
	report := ProbeReport{Version: 1, Generated: time.Now().UTC().Format(time.RFC3339Nano), Engine: EngineVersion, Tokens: tokens, Policy: named, KeyTypes: keyCounts(tokens), Usage: usage, Notes: []string{
		"Supported mechanisms are live gateway discovery filtered by policy; engine ranges are not the enforced or qualified parameter limits.",
		"No-login inventory contains public token key objects only. Private/secret metadata requires an operating role and that token's user PIN. Session objects are excluded.",
		"Usage covers all retained audit history through the stated ID, including retired keys/tokens; it excludes cryptography outside the PKCS#11 gateway, RNG, initialization and discovery.",
		"Confirmed counts cover successful single/final calls that executed, including legacy calls whose functions have no buffer-query form. Older ambiguous successes stay unclassified. Counts are calls, not unique application transactions.",
		"Audit does not record the key ID or mechanism parameters; usage alone cannot identify a key's PQC parameter set, curve, RSA size or application protocol.",
	}}
	respond(w, 200, report)
}
