package p11

import (
	"encoding/hex"
	"fmt"
	"github.com/miekg/pkcs11"
	"math/big"
	"sort"
	"strings"
)

type MechanismCapability struct {
	MechanismDescription
	MinKeySize uint     `json:"engine_min_key_size"`
	MaxKeySize uint     `json:"engine_max_key_size"`
	Operations []string `json:"operations"`
}
type DiscoveryToken struct {
	Token
	Mechanisms     []MechanismCapability `json:"mechanisms"`
	Keys           []Key                 `json:"keys"`
	InventoryScope string                `json:"inventory_scope"`
}

func discover(p *pkcs11.Ctx, slots []uint, tokens []Token) ([]DiscoveryToken, error) {
	out := []DiscoveryToken{}
	for _, slot := range slots {
		info, err := p.GetTokenInfo(slot)
		if err != nil {
			return nil, err
		}
		if info.Flags&pkcs11.CKF_TOKEN_INITIALIZED == 0 {
			continue
		}
		var token Token
		for _, t := range tokens {
			if t.Serial == info.SerialNumber {
				token = t
				break
			}
		}
		// Strings from the binding may be padded; reuse normalized token matching.
		if token.Serial == "" {
			token = Token{Serial: strings.TrimSpace(info.SerialNumber), Label: strings.TrimSpace(info.Label), Initialized: true, Flags: info.Flags}
		}
		d := DiscoveryToken{Token: token, Mechanisms: []MechanismCapability{}, Keys: []Key{}, InventoryScope: "public token key objects only; private and secret objects not inspected"}
		mechanisms, err := p.GetMechanismList(slot)
		if err != nil {
			return nil, err
		}
		sort.Slice(mechanisms, func(i, j int) bool { return mechanisms[i].Mechanism < mechanisms[j].Mechanism })
		for _, m := range mechanisms {
			details, e := p.GetMechanismInfo(slot, []*pkcs11.Mechanism{m})
			if e != nil {
				return nil, e
			}
			operations := []string{}
			for _, flag := range []struct {
				bit  uint
				name string
			}{{pkcs11.CKF_GENERATE_KEY_PAIR, "generate key pair"}, {pkcs11.CKF_GENERATE, "generate key"}, {pkcs11.CKF_SIGN, "sign"}, {pkcs11.CKF_VERIFY, "verify"}, {pkcs11.CKF_ENCRYPT, "encrypt"}, {pkcs11.CKF_DECRYPT, "decrypt"}, {pkcs11.CKF_WRAP, "wrap"}, {pkcs11.CKF_UNWRAP, "unwrap"}, {pkcs11.CKF_DERIVE, "derive"}, {pkcs11.CKF_DIGEST, "digest"}, {0x10000000, "encapsulate"}, {0x20000000, "decapsulate"}} {
				if details.Flags&flag.bit != 0 {
					operations = append(operations, flag.name)
				}
			}
			d.Mechanisms = append(d.Mechanisms, MechanismCapability{DescribeMechanism(uint64(m.Mechanism)), details.MinKeySize, details.MaxKeySize, operations})
		}
		h, e := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION)
		if e != nil {
			return nil, e
		}
		objects, e := findObjects(p, h, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY)})
		if e == nil {
			d.Keys, e = readKeys(p, h, objects)
		}
		closeErr := p.CloseSession(h)
		if e != nil {
			return nil, e
		}
		if closeErr != nil {
			return nil, closeErr
		}
		out = append(out, d)
	}
	return out, nil
}
func findObjects(p *pkcs11.Ctx, h pkcs11.SessionHandle, attrs []*pkcs11.Attribute) ([]pkcs11.ObjectHandle, error) {
	if err := p.FindObjectsInit(h, attrs); err != nil {
		return nil, err
	}
	defer p.FindObjectsFinal(h)
	objects := []pkcs11.ObjectHandle{}
	for {
		batch, _, err := p.FindObjects(h, 64)
		if err != nil {
			return nil, err
		}
		objects = append(objects, batch...)
		if len(batch) == 0 {
			return objects, nil
		}
		if len(objects) > 10000 {
			return nil, fmt.Errorf("inventory limit exceeded")
		}
	}
}
func readKeys(p *pkcs11.Ctx, h pkcs11.SessionHandle, objects []pkcs11.ObjectHandle) ([]Key, error) {
	keys := []Key{}
	for _, obj := range objects {
		val, e := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, nil), pkcs11.NewAttribute(pkcs11.CKA_ID, nil), pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil)})
		if e != nil {
			return nil, e
		}
		klass := Number(val[0].Value)
		name := map[uint]string{pkcs11.CKO_PUBLIC_KEY: "public", pkcs11.CKO_PRIVATE_KEY: "private", pkcs11.CKO_SECRET_KEY: "secret", pkcs11.CKO_CERTIFICATE: "certificate", pkcs11.CKO_DATA: "data"}[klass]
		k := Key{Class: name, ID: hex.EncodeToString(val[1].Value), Label: string(val[2].Value), Token: true}
		if klass == pkcs11.CKO_PRIVATE_KEY || klass == pkcs11.CKO_SECRET_KEY || klass == pkcs11.CKO_PUBLIC_KEY {
			typ, e := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil)})
			if e != nil {
				return nil, e
			}
			k.Type = Number(typ[0].Value)
			k.Algorithm = KeyTypeName(k.Type)
			if k.Type == 0x46 || k.Type == 0x47 {
				k.ParameterSet = StatefulParameter(k.Algorithm)
				remaining, e := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(0xc8534d02, nil)})
				if e != nil {
					return nil, e
				}
				count := uint64(Number(remaining[0].Value))
				k.RemainingSignatures = &count
			}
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
			// Read only public parameters or length attributes; never key values or seeds.
			if k.Type == pkcs11.CKK_RSA {
				a, e := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_MODULUS, nil)})
				if e == nil {
					k.Bits = uint(new(big.Int).SetBytes(a[0].Value).BitLen())
				}
			} else if k.Type == pkcs11.CKK_EC {
				a, e := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, nil)})
				if e == nil {
					switch hex.EncodeToString(a[0].Value) {
					case "06082a8648ce3d030107":
						k.Curve = "P-256"
					case "06052b81040022":
						k.Curve = "P-384"
					}
				}
			} else if k.Type == pkcs11.CKK_AES || k.Type == pkcs11.CKK_GENERIC_SECRET {
				a, e := p.GetAttributeValue(h, obj, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, nil)})
				if e == nil {
					k.Bits = Number(a[0].Value) * 8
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
	return keys, nil
}
