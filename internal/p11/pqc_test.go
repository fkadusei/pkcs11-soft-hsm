package p11

import "testing"

func TestPQCParameterSets(t *testing.T) {
	for _, a := range []string{"ML-KEM", "ML-DSA"} {
		set, err := PQCParameter(a, "", 0)
		if err != nil || set != 2 {
			t.Fatalf("%s default: %v %v", a, set, err)
		}
	}
	for _, c := range []struct {
		algorithm, name string
		want            uint
	}{
		{"ML-KEM", "512", 1}, {"ML-KEM", "768", 2}, {"ML-KEM", "1024", 3},
		{"ML-DSA", "44", 1}, {"ML-DSA", "65", 2}, {"ML-DSA", "87", 3},
	} {
		got, err := PQCParameter(c.algorithm, c.name, 0)
		if err != nil || got != c.want {
			t.Fatalf("%+v: %v %v", c, got, err)
		}
	}
	for _, c := range []struct {
		algorithm, name string
		bits            int
	}{
		{"ML-KEM", "65", 0}, {"ML-DSA", "768", 0}, {"ML-KEM", "768", 256}, {"RSA", "768", 0},
	} {
		if _, err := PQCParameter(c.algorithm, c.name, c.bits); err == nil {
			t.Fatalf("accepted invalid request %+v", c)
		}
	}
}
