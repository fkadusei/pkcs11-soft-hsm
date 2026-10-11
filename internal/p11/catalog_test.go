package p11

import (
	"strings"
	"testing"
)

func TestCatalogNamesAndUnknowns(t *testing.T) {
	for _, c := range []struct {
		id   uint64
		name string
	}{{15, "CKM_ML_KEM_KEY_PAIR_GEN"}, {23, "CKM_ML_KEM"}, {28, "CKM_ML_DSA_KEY_PAIR_GEN"}, {29, "CKM_ML_DSA"}, {0, "CKM_RSA_PKCS_KEY_PAIR_GEN"}} {
		if m := DescribeMechanism(c.id); m.PKCS11 != c.name || m.Name == "" || m.Hex == "" {
			t.Fatalf("wrong name: %+v", m)
		}
	}
	if m := DescribeMechanism(0x80001234); !strings.Contains(m.Name, "0x80001234") || m.Family != "Unknown" || m.PKCS11 != "" {
		t.Fatalf("invented mechanism: %+v", m)
	}
	if KeyTypeName(0x49) != "ML-KEM" || KeyTypeName(0x4a) != "ML-DSA" || !strings.Contains(KeyTypeName(0x9999), "0x00009999") {
		t.Fatal("incorrect key names")
	}
}
