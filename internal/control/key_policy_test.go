package control

import (
	"encoding/json"
	"github.com/miekg/pkcs11"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func p2Fixture(t *testing.T) (*Store, *PartitionRuntime, Principal, LogicalKey) {
	t.Helper()
	s := testStore(t)
	p, err := NewPartitionRuntime(s, "alpha", "/run/gateway", "/module", []string{"signer"})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Start()
	testAssignment(t, s, p, "signer")
	secret, err := s.CreateIdentity("key-owner", "operator", 86400)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.SetMember("key-owner", 3600)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := s.Authenticate(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.EnableKeyPolicy(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	admin := Principal{Name: "security", Role: "administrator"}
	k, _, err := s.beginLogicalKey(admin, "token", "key-owner", "RSA", "metadata label")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]string{"id": strings.Repeat("a", 32), "public_ref": "7265662d707562", "private_ref": "7265662d70726976", "fingerprint": strings.Repeat("b", 64)})
	k, err = s.activateLogicalKey(k.ID, data)
	if err != nil {
		t.Fatal(err)
	}
	return s, p, owner, k
}
func TestP2SignOnlyAndEpochRecheck(t *testing.T) {
	s, _, owner, key := p2Fixture(t)
	base := Call{Caller: "application", Application: "signer", Token: "token", KeyPolicy: keyPolicyMode, ObjectRef: key.privateRef, Mechanism: 0x40, HasMechanism: true, Function: "C_SignInit"}
	if rv, _, _ := s.keyDecision(base); rv == 0 {
		t.Fatal("ungranted sign allowed")
	}
	if _, err := s.grantKey(owner, key.ID, "signer", 3600); err != nil {
		t.Fatal(err)
	}
	rv, _, epoch := s.keyDecision(base)
	if rv != 0 || len(epoch) != 64 {
		t.Fatal(rv, epoch)
	}
	final := base
	final.Function = "C_SignFinal"
	final.KeyEpoch = epoch
	if rv, _, _ := s.keyDecision(final); rv != 0 {
		t.Fatal("current key lease denied", rv)
	}
	for _, fn := range []string{"C_CopyObject", "C_SetAttributeValue", "C_DestroyObject", "C_CreateObject", "C_UnwrapKey", "C_DeriveKey", "C_WrapKey", "C_EncryptInit", "C_DecryptInit", "C_DigestKey", "C_VerifyInit", "C_SetPIN"} {
		c := base
		c.Function = fn
		if rv, _, _ := s.keyDecision(c); rv != pkcs11.CKR_ACTION_PROHIBITED {
			t.Fatal("sign grant escaped", fn, rv)
		}
	}
	changed := base
	changed.ObjectRef = "6f74686572"
	if rv, _, _ := s.keyDecision(changed); rv == 0 {
		t.Fatal("unrelated object admitted")
	}
	if err := s.revokeKey(owner, key.ID, "signer"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.grantKey(owner, key.ID, "signer", 3600); err != nil {
		t.Fatal(err)
	}
	if rv, _, _ := s.keyDecision(final); rv == 0 {
		t.Fatal("revoked/reissued grant revived initialized operation")
	}
	if rv, _, _ := s.keyDecision(base); rv != 0 {
		t.Fatal("new initialization denied", rv)
	}
}
func TestP2SelectorsAreNotAuthority(t *testing.T) {
	s, _, owner, key := p2Fixture(t)
	_, _ = s.grantKey(owner, key.ID, "signer", 3600)
	_, err := s.DB.Exec("UPDATE logical_keys SET object_id=?,label=? WHERE id=?", strings.Repeat("c", 32), "changed label", key.ID)
	if err != nil {
		t.Fatal(err)
	}
	call := Call{Function: "C_SignInit", Caller: "application", Application: "signer", Token: "token", KeyPolicy: keyPolicyMode, ObjectRef: key.privateRef, Mechanism: 0x40, HasMechanism: true}
	if rv, _, _ := s.keyDecision(call); rv != 0 {
		t.Fatal("selector affected immutable ref", rv)
	}
	call.ObjectRef = strings.Repeat("c", 32)
	if rv, _, _ := s.keyDecision(call); rv == 0 {
		t.Fatal("selector forged authority")
	}
	call.ObjectRef = key.privateRef
	call.KeyPolicy = ""
	if rv, _, _ := s.keyDecision(call); rv == 0 {
		t.Fatal("old provider bypassed P2")
	}
	_, err = s.DB.Exec("UPDATE key_sign_grants SET expires=?", time.Now().Unix()-1)
	if err != nil {
		t.Fatal(err)
	}
	call.KeyPolicy = keyPolicyMode
	if rv, _, _ := s.keyDecision(call); rv == 0 {
		t.Fatal("expired key grant admitted")
	}
}

func TestP2FreshStoreAndRecycledOwner(t *testing.T) {
	s := testStore(t)
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "existing-object"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableKeyPolicy(directory); err == nil {
		t.Fatal("existing store silently enrolled")
	}
	var count int
	if err := s.DB.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='logical_keys'").Scan(&count); err != nil || count != 0 {
		t.Fatal("failed opt-in changed schema", err)
	}
	s, _, owner, key := p2Fixture(t)
	if !s.keyOwner(owner, key) {
		t.Fatal("original owner missing")
	}
	if _, err := s.DB.Exec("UPDATE partition_identity_ids SET id='replacement-incarnation' WHERE name=?", owner.Name); err != nil {
		t.Fatal(err)
	}
	if s.keyOwner(owner, key) {
		t.Fatal("recycled identity inherited key")
	}
	if _, err := s.grantKey(owner, key.ID, "signer", 3600); err == nil {
		t.Fatal("recycled owner granted key")
	}
}

func TestP2UnknownSelectorKeepsDenialVisible(t *testing.T) {
	s, _, owner, _ := p2Fixture(t)
	id, err := s.Intent(owner.Name, "HTTP PUT key grant", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.keyAudit(id, Call{ProvisionID: "invalid-client-selector"}); err != nil {
		t.Fatal(err)
	}
	if err = s.Complete(id, "denied", 403, "unknown key"); err != nil {
		t.Fatal(err)
	}
	events, err := s.Events(10)
	if err != nil {
		t.Fatal(err)
	}
	visible := s.p2VisibleEvents(owner, events)
	found := false
	for _, event := range visible {
		if event.ID == id {
			found = true
			if event.LogicalKeyID != "" {
				t.Fatal("unknown path value persisted as trusted key identity")
			}
		}
	}
	if !found {
		t.Fatal("unknown-key denial hidden from audit")
	}
}
