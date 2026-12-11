package p11

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/miekg/pkcs11"
	"os"
	"strings"
)

type Request struct {
	Action       string `json:"action"`
	Token        string `json:"token"`
	Label        string `json:"label"`
	PIN          string `json:"pin"`
	SOPIN        string `json:"so_pin"`
	NewPIN       string `json:"new_pin"`
	Algorithm    string `json:"algorithm"`
	Bits         int    `json:"bits"`
	ParameterSet string `json:"parameter_set,omitempty"`
	ID           string `json:"id"`
	Extractable  bool   `json:"extractable"`
}
type Token struct {
	Serial      string `json:"serial"`
	Label       string `json:"label"`
	Initialized bool   `json:"initialized"`
	Flags       uint   `json:"flags"`
}
type Key struct {
	RemainingSignatures *uint64 `json:"remaining_signatures,omitempty"`
	ID                  string  `json:"id"`
	Label               string  `json:"label"`
	Class               string  `json:"class"`
	Type                uint    `json:"type"`
	Algorithm           string  `json:"algorithm,omitempty"`
	Bits                uint    `json:"bits,omitempty"`
	Curve               string  `json:"curve,omitempty"`
	Sensitive           bool    `json:"sensitive"`
	Extractable         bool    `json:"extractable"`
	Token               bool    `json:"token"`
	ParameterSet        string  `json:"parameter_set,omitempty"`
}

func Number(b []byte) uint {
	if len(b) == 8 {
		return uint(binary.LittleEndian.Uint64(b))
	}
	if len(b) == 4 {
		return uint(binary.LittleEndian.Uint32(b))
	}
	return 0
}

func Run(r Request) (any, error) {
	module := os.Getenv("HSM_MODULE")
	if module == "" {
		module = "/opt/hsm/libhsm-gateway.so"
	}
	p := pkcs11.New(module)
	if p == nil {
		return nil, errors.New("PKCS#11 module unavailable")
	}
	defer p.Destroy()
	if err := p.Initialize(); err != nil {
		return nil, err
	}
	defer p.Finalize()
	slots, err := p.GetSlotList(true)
	if err != nil {
		return nil, err
	}
	tokens := []Token{}
	var chosen uint
	found := false
	for _, slot := range slots {
		i, e := p.GetTokenInfo(slot)
		if e != nil {
			continue
		}
		initialized := i.Flags&pkcs11.CKF_TOKEN_INITIALIZED != 0
		t := Token{Serial: strings.TrimSpace(i.SerialNumber), Label: strings.TrimSpace(i.Label), Initialized: initialized, Flags: i.Flags}
		tokens = append(tokens, t)
		if r.Token != "" && t.Serial == r.Token {
			chosen = slot
			found = true
		}
		if r.Action == "init" && r.Token == "" && !initialized && !found {
			chosen = slot
			found = true
		}
	}
	if r.Action == "probe" {
		return discover(p, slots, tokens)
	}
	if r.Action == "tokens" {
		return tokens, nil
	}
	if !found {
		return nil, errors.New("token not found")
	}
	if r.Action == "init" {
		if len(r.Label) < 1 || len(r.Label) > 32 || len(r.SOPIN) < 8 || len(r.PIN) < 8 {
			return nil, errors.New("label must be 1..32 bytes; PINs must be at least 8 bytes")
		}
		if err = p.InitToken(chosen, r.SOPIN, r.Label); err != nil {
			return nil, err
		}
		h, e := p.OpenSession(chosen, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
		if e != nil {
			return nil, e
		}
		defer p.CloseSession(h)
		if err = p.Login(h, pkcs11.CKU_SO, r.SOPIN); err != nil {
			return nil, err
		}
		if err = p.InitPIN(h, r.PIN); err != nil {
			return nil, err
		}
		i, e := p.GetTokenInfo(chosen)
		if e != nil {
			return nil, e
		}
		return Token{Serial: strings.TrimSpace(i.SerialNumber), Label: strings.TrimSpace(i.Label), Initialized: true, Flags: i.Flags}, nil
	}
	h, err := p.OpenSession(chosen, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return nil, err
	}
	defer p.CloseSession(h)
	loginType := uint(pkcs11.CKU_USER)
	pin := r.PIN
	if r.Action == "init-pin" {
		loginType = pkcs11.CKU_SO
		pin = r.SOPIN
	}
	if err = p.Login(h, loginType, pin); err != nil {
		return nil, err
	}
	defer p.Logout(h)
	switch r.Action {
	case "init-pin":
		if len(r.NewPIN) < 8 {
			return nil, errors.New("new PIN must be at least 8 bytes")
		}
		return map[string]bool{"changed": true}, p.InitPIN(h, r.NewPIN)
	case "set-pin":
		if len(r.NewPIN) < 8 {
			return nil, errors.New("new PIN must be at least 8 bytes")
		}
		return map[string]bool{"changed": true}, p.SetPIN(h, r.PIN, r.NewPIN)
	case "generate", "generate-managed":
		if r.ParameterSet != "" && r.Algorithm != "ML-KEM" && r.Algorithm != "ML-DSA" && r.Algorithm != "LMS" && r.Algorithm != "XMSS" {
			return nil, errors.New("parameter_set is only valid for PQC algorithms")
		}
		managed := r.Action == "generate-managed"
		if managed && !(r.Algorithm == "RSA" && r.Bits == 2048 || r.Algorithm == "ML-DSA" && r.ParameterSet == "65" && r.Bits == 0) {
			return nil, errors.New("P2 supports RSA-2048 and ML-DSA-65 only")
		}
		var generatedPublic, generatedPrivate pkcs11.ObjectHandle
		id := make([]byte, 16)
		if _, err = rand.Read(id); err != nil {
			return nil, err
		}
		if len(r.Label) < 1 || len(r.Label) > 128 {
			return nil, errors.New("key label must be 1..128 bytes")
		}
		common := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_LABEL, r.Label), pkcs11.NewAttribute(pkcs11.CKA_ID, id)}
		if managed {
			common = append(common, pkcs11.NewAttribute(pkcs11.CKA_MODIFIABLE, false), pkcs11.NewAttribute(pkcs11.CKA_COPYABLE, false), pkcs11.NewAttribute(pkcs11.CKA_DESTROYABLE, false))
		}
		private := append(append([]*pkcs11.Attribute{}, common...), pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true), pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true), pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, r.Extractable))
		switch r.Algorithm {
		case "LMS", "XMSS":
			name := StatefulParameter(r.Algorithm)
			if r.Bits != 0 || r.Extractable || (r.ParameterSet != "" && r.ParameterSet != name) {
				return nil, errors.New("stateful profile requires its fixed parameter_set, no bits, and non-extractable keys")
			}
			mechanism, keyType := uint(0x4032), uint(0x46)
			pub := append(append([]*pkcs11.Attribute{}, common...), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true))
			private = append(private, pkcs11.NewAttribute(pkcs11.CKA_SIGN, true))
			if r.Algorithm == "XMSS" {
				mechanism, keyType = 0x4034, 0x47
				pub = append(pub, pkcs11.NewAttribute(0x61d, uint(1)))
			} else {
				private = append(private, pkcs11.NewAttribute(0x617, uint(1)), pkcs11.NewAttribute(0x61a, uint(5)), pkcs11.NewAttribute(0x61b, uint(4)))
			}
			pub = append(pub, pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType))
			private = append(private, pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType))
			generatedPublic, generatedPrivate, err = p.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)}, pub, private)
		case "ML-KEM", "ML-DSA":
			set, e := PQCParameter(r.Algorithm, r.ParameterSet, r.Bits)
			if e != nil {
				return nil, e
			}
			mechanism, keyType, usage := uint(0x0f), uint(0x49), uint(0x633)
			privateUsage := uint(0x634)
			if r.Algorithm == "ML-DSA" {
				mechanism, keyType, usage, privateUsage = 0x1c, 0x4a, pkcs11.CKA_VERIFY, pkcs11.CKA_SIGN
			}
			pub := append(append([]*pkcs11.Attribute{}, common...), pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType), pkcs11.NewAttribute(0x61d, set), pkcs11.NewAttribute(usage, true))
			private = append(private, pkcs11.NewAttribute(privateUsage, true))
			generatedPublic, generatedPrivate, err = p.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)}, pub, private)
		case "RSA":
			if r.Bits != 2048 && r.Bits != 3072 && r.Bits != 4096 {
				return nil, errors.New("RSA bits must be 2048, 3072 or 4096")
			}
			pub := append(append([]*pkcs11.Attribute{}, common...), pkcs11.NewAttribute(pkcs11.CKA_MODULUS_BITS, r.Bits), pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true), pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, !managed), pkcs11.NewAttribute(pkcs11.CKA_WRAP, !managed))
			private = append(private, pkcs11.NewAttribute(pkcs11.CKA_SIGN, true), pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, !managed), pkcs11.NewAttribute(pkcs11.CKA_UNWRAP, !managed))
			generatedPublic, generatedPrivate, err = p.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, nil)}, pub, private)
		case "EC":
			curve := []byte{6, 8, 42, 134, 72, 206, 61, 3, 1, 7}
			if r.Bits == 384 {
				curve = []byte{6, 5, 43, 129, 4, 0, 34}
			} else if r.Bits != 256 {
				return nil, errors.New("EC bits must be 256 or 384")
			}
			pub := append(append([]*pkcs11.Attribute{}, common...), pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, curve), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true))
			private = append(private, pkcs11.NewAttribute(pkcs11.CKA_SIGN, true), pkcs11.NewAttribute(pkcs11.CKA_DERIVE, true))
			generatedPublic, generatedPrivate, err = p.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)}, pub, private)
		case "AES":
			if r.Bits != 128 && r.Bits != 256 {
				return nil, errors.New("AES bits must be 128 or 256")
			}
			private = append(private, pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, r.Bits/8), pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true), pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true), pkcs11.NewAttribute(pkcs11.CKA_WRAP, true), pkcs11.NewAttribute(pkcs11.CKA_UNWRAP, true))
			_, err = p.GenerateKey(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_KEY_GEN, nil)}, private)
		case "HMAC":
			if r.Bits != 256 && r.Bits != 384 {
				return nil, errors.New("HMAC bits must be 256 or 384")
			}
			private = append(private, pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_GENERIC_SECRET), pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, r.Bits/8), pkcs11.NewAttribute(pkcs11.CKA_SIGN, true), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true))
			_, err = p.GenerateKey(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_GENERIC_SECRET_KEY_GEN, nil)}, private)
		default:
			return nil, errors.New("algorithm must be RSA, EC, AES, HMAC, ML-KEM, ML-DSA, LMS or XMSS")
		}
		if err != nil {
			return nil, err
		}
		if managed {
			publicRef, e := p.GetAttributeValue(h, generatedPublic, []*pkcs11.Attribute{pkcs11.NewAttribute(0xc8534d01, nil)})
			if e != nil {
				return nil, e
			}
			privateRef, e := p.GetAttributeValue(h, generatedPrivate, []*pkcs11.Attribute{pkcs11.NewAttribute(0xc8534d01, nil)})
			if e != nil {
				return nil, e
			}
			attributes := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil)}
			if r.Algorithm == "RSA" {
				attributes = []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_MODULUS, nil), pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, nil)}
			}
			values, e := p.GetAttributeValue(h, generatedPublic, attributes)
			if e != nil {
				return nil, e
			}
			hash := sha256.New()
			hash.Write([]byte(r.Algorithm))
			for _, v := range values {
				fmt.Fprintf(hash, "%d:", len(v.Value))
				hash.Write(v.Value)
			}
			return map[string]string{"id": hex.EncodeToString(id), "public_ref": hex.EncodeToString(publicRef[0].Value), "private_ref": hex.EncodeToString(privateRef[0].Value), "fingerprint": hex.EncodeToString(hash.Sum(nil))}, nil
		}
		return map[string]string{"id": hex.EncodeToString(id), "label": r.Label}, nil
	case "inventory", "destroy":
		attrs := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true)}
		if r.Action == "destroy" {
			id, e := hex.DecodeString(r.ID)
			if e != nil || len(id) != 16 {
				return nil, errors.New("id must be a generated 16-byte hex identifier")
			}
			attrs = append(attrs, pkcs11.NewAttribute(pkcs11.CKA_ID, id))
		}
		objects, e := findObjects(p, h, attrs)
		if e != nil {
			return nil, e
		}
		if r.Action == "destroy" {
			for _, obj := range objects {
				if err = p.DestroyObject(h, obj); err != nil {
					return nil, err
				}
			}
			return map[string]int{"destroyed": len(objects)}, nil
		}
		return readKeys(p, h, objects)

	default:
		return nil, fmt.Errorf("unsupported worker action")
	}
}

func StatefulParameter(algorithm string) string {
	if algorithm == "LMS" {
		return "SHA256-M32-H5-W8"
	}
	if algorithm == "XMSS" {
		return "XMSS-SHA2_10_256"
	}
	return ""
}

// Parameter sets are algorithm names, not modulus sizes or security-bit counts.
func PQCParameter(algorithm, name string, bits int) (uint, error) {
	if bits != 0 {
		return 0, errors.New("PQC uses parameter_set; omit bits")
	}
	names := []string{"512", "768", "1024"}
	if algorithm == "ML-DSA" {
		names = []string{"44", "65", "87"}
	} else if algorithm != "ML-KEM" {
		return 0, errors.New("unknown PQC algorithm")
	}
	if name == "" {
		name = names[1]
	}
	for i, n := range names {
		if name == n {
			return uint(i + 1), nil
		}
	}
	return 0, fmt.Errorf("unsupported %s parameter_set %q", algorithm, name)
}
