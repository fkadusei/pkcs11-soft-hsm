package p11

import (
	"crypto/rand"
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
	ID           string `json:"id"`
	Label        string `json:"label"`
	Class        string `json:"class"`
	Type         uint   `json:"type"`
	Sensitive    bool   `json:"sensitive"`
	Extractable  bool   `json:"extractable"`
	Token        bool   `json:"token"`
	ParameterSet string `json:"parameter_set,omitempty"`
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
	case "generate":
		if r.ParameterSet != "" && r.Algorithm != "ML-KEM" && r.Algorithm != "ML-DSA" {
			return nil, errors.New("parameter_set is only valid for PQC algorithms")
		}
		id := make([]byte, 16)
		if _, err = rand.Read(id); err != nil {
			return nil, err
		}
		if len(r.Label) < 1 || len(r.Label) > 128 {
			return nil, errors.New("key label must be 1..128 bytes")
		}
		common := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_LABEL, r.Label), pkcs11.NewAttribute(pkcs11.CKA_ID, id)}
		private := append(append([]*pkcs11.Attribute{}, common...), pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true), pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true), pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, r.Extractable))
		switch r.Algorithm {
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
			_, _, err = p.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)}, pub, private)
		case "RSA":
			if r.Bits != 2048 && r.Bits != 3072 && r.Bits != 4096 {
				return nil, errors.New("RSA bits must be 2048, 3072 or 4096")
			}
			pub := append(append([]*pkcs11.Attribute{}, common...), pkcs11.NewAttribute(pkcs11.CKA_MODULUS_BITS, r.Bits), pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true), pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true), pkcs11.NewAttribute(pkcs11.CKA_WRAP, true))
			private = append(private, pkcs11.NewAttribute(pkcs11.CKA_SIGN, true), pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true), pkcs11.NewAttribute(pkcs11.CKA_UNWRAP, true))
			_, _, err = p.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, nil)}, pub, private)
		case "EC":
			curve := []byte{6, 8, 42, 134, 72, 206, 61, 3, 1, 7}
			if r.Bits == 384 {
				curve = []byte{6, 5, 43, 129, 4, 0, 34}
			} else if r.Bits != 256 {
				return nil, errors.New("EC bits must be 256 or 384")
			}
			pub := append(append([]*pkcs11.Attribute{}, common...), pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, curve), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true))
			private = append(private, pkcs11.NewAttribute(pkcs11.CKA_SIGN, true), pkcs11.NewAttribute(pkcs11.CKA_DERIVE, true))
			_, _, err = p.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)}, pub, private)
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
			return nil, errors.New("algorithm must be RSA, EC, AES, HMAC, ML-KEM or ML-DSA")
		}
		if err != nil {
			return nil, err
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
		if err = p.FindObjectsInit(h, attrs); err != nil {
			return nil, err
		}
		objects := []pkcs11.ObjectHandle{}
		for {
			batch, _, e := p.FindObjects(h, 64)
			if e != nil {
				_ = p.FindObjectsFinal(h)
				return nil, e
			}
			objects = append(objects, batch...)
			if len(batch) == 0 {
				break
			}
			if len(objects) > 10000 {
				_ = p.FindObjectsFinal(h)
				return nil, errors.New("inventory limit exceeded")
			}
		}
		if err = p.FindObjectsFinal(h); err != nil {
			return nil, err
		}
		keys := []Key{}
		for _, obj := range objects {
			if r.Action == "destroy" {
				if err = p.DestroyObject(h, obj); err != nil {
					return nil, err
				}
				continue
			}
			val, e := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, nil), pkcs11.NewAttribute(pkcs11.CKA_ID, nil), pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil)})
			if e != nil {
				return nil, e
			}
			klass := Number(val[0].Value)
			name := map[uint]string{pkcs11.CKO_PUBLIC_KEY: "public", pkcs11.CKO_PRIVATE_KEY: "private", pkcs11.CKO_SECRET_KEY: "secret", pkcs11.CKO_CERTIFICATE: "certificate", pkcs11.CKO_DATA: "data"}[klass]
			k := Key{Class: name, ID: hex.EncodeToString(val[1].Value), Label: string(val[2].Value), Token: true}
			if klass == pkcs11.CKO_PRIVATE_KEY || klass == pkcs11.CKO_SECRET_KEY || klass == pkcs11.CKO_PUBLIC_KEY {
				typ, e := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil)})
				if e == nil {
					k.Type = Number(typ[0].Value)
					if k.Type == 0x49 || k.Type == 0x4a {
						params, pe := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(0x61d, nil)})
						if pe != nil {
							return nil, pe
						}
						names := []string{"", "512", "768", "1024"}
						if k.Type == 0x4a {
							names = []string{"", "44", "65", "87"}
						}
						index := Number(params[0].Value)
						if index < uint(len(names)) {
							k.ParameterSet = names[index]
						}
					}
				}
			}
			if klass == pkcs11.CKO_PRIVATE_KEY || klass == pkcs11.CKO_SECRET_KEY {
				v, e := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil), pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil)})
				if e != nil {
					return nil, e
				}
				k.Sensitive = len(v[0].Value) > 0 && v[0].Value[0] != 0
				k.Extractable = len(v[1].Value) > 0 && v[1].Value[0] != 0
			}
			keys = append(keys, k)
		}
		if r.Action == "destroy" {
			return map[string]int{"destroyed": len(objects)}, nil
		}
		return keys, nil
	default:
		return nil, fmt.Errorf("unsupported worker action")
	}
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
