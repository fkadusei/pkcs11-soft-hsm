package control

import "testing"

func TestCryptoProfileAdmission(t *testing.T) {
	for _, profile := range []string{"", "legacy"} {
		if err := CheckCryptoProfile(profile); err != nil {
			t.Fatal(err)
		}
	}
	for _, profile := range []string{"fips140-3-l1", "fips", "LEGACY", " legacy", "legacy "} {
		if err := CheckCryptoProfile(profile); err == nil {
			t.Fatalf("unqualified profile admitted: %q", profile)
		}
	}
}
