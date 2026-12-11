package p11

import "fmt"

// The catalog names identifiers; availability always comes from the gateway.
type MechanismDescription struct {
	ID      uint64 `json:"id"`
	Hex     string `json:"hex"`
	Name    string `json:"name"`
	PKCS11  string `json:"pkcs11"`
	Family  string `json:"family"`
	Profile string `json:"profile"`
}

var mechanismCatalog = map[uint64][4]string{
	0x4032: {"LMS key-pair generation (HSS level 1)", "CKM_HSS_KEY_PAIR_GEN", "LMS", "Opt-in witnessed profile; SHA256-M32-H5-W8; 32 signatures"},
	0x4033: {"LMS signatures (HSS level 1)", "CKM_HSS", "LMS", "Single-part; witnessed index reservation before signing"},
	0x4034: {"XMSS key-pair generation", "CKM_XMSS_KEY_PAIR_GEN", "XMSS", "Opt-in witnessed profile; XMSS-SHA2_10_256; 1024 signatures"},
	0x4036: {"XMSS signatures", "CKM_XMSS", "XMSS", "Single-part; witnessed index reservation before signing"},
	0:      {"RSA key-pair generation", "CKM_RSA_PKCS_KEY_PAIR_GEN", "RSA", "Generated keys: 2048/3072/4096 bits"},
	1:      {"RSA PKCS#1 v1.5", "CKM_RSA_PKCS", "RSA", "Raw signatures require DigestInfo; key attributes restrict use"},
	9:      {"RSA OAEP", "CKM_RSA_PKCS_OAEP", "RSA", "SHA-1/MGF1-SHA1, empty label"},
	13:     {"RSA PSS", "CKM_RSA_PKCS_PSS", "RSA", "SHA-256/MGF1-SHA256 or SHA-384/MGF1-SHA384"},
	15:     {"ML-KEM key-pair generation", "CKM_ML_KEM_KEY_PAIR_GEN", "ML-KEM", "ML-KEM-512/768/1024"},
	23:     {"ML-KEM encapsulation / decapsulation", "CKM_ML_KEM", "ML-KEM", "Protected 32-byte generic secret; no mechanism parameters"},
	28:     {"ML-DSA key-pair generation", "CKM_ML_DSA_KEY_PAIR_GEN", "ML-DSA", "ML-DSA-44/65/87"},
	29:     {"ML-DSA signatures", "CKM_ML_DSA", "ML-DSA", "Qualified: pure signatures with empty context"},
	0x40:   {"RSA PKCS#1 with SHA-256", "CKM_SHA256_RSA_PKCS", "RSA", "SHA-256"},
	0x41:   {"RSA PKCS#1 with SHA-384", "CKM_SHA384_RSA_PKCS", "RSA", "SHA-384"},
	0x43:   {"RSA PSS with SHA-256", "CKM_SHA256_RSA_PKCS_PSS", "RSA", "SHA-256/MGF1-SHA256"},
	0x44:   {"RSA PSS with SHA-384", "CKM_SHA384_RSA_PKCS_PSS", "RSA", "SHA-384/MGF1-SHA384"},
	0x250:  {"SHA-256 digest", "CKM_SHA256", "SHA-256", "SHA-256"},
	0x251:  {"HMAC with SHA-256", "CKM_SHA256_HMAC", "HMAC", "SHA-256"},
	0x260:  {"SHA-384 digest", "CKM_SHA384", "SHA-384", "SHA-384"},
	0x261:  {"HMAC with SHA-384", "CKM_SHA384_HMAC", "HMAC", "SHA-384"},
	0x350:  {"Generic secret generation", "CKM_GENERIC_SECRET_KEY_GEN", "Generic secret", "Key type does not determine its eventual mechanism"},
	0x1040: {"EC key-pair generation", "CKM_EC_KEY_PAIR_GEN", "EC", "Generated keys: P-256/P-384"},
	0x1041: {"ECDSA signatures", "CKM_ECDSA", "EC", "Raw fixed-width r || s signature"},
	0x1044: {"ECDSA with SHA-256", "CKM_ECDSA_SHA256", "EC", "SHA-256"},
	0x1045: {"ECDSA with SHA-384", "CKM_ECDSA_SHA384", "EC", "SHA-384"},
	0x1050: {"ECDH derivation", "CKM_ECDH1_DERIVE", "EC", "P-256/P-384 qualified; result template and KDF matter"},
	0x1080: {"AES key generation", "CKM_AES_KEY_GEN", "AES", "Generated keys: 128/256 bits"},
	0x1087: {"AES GCM", "CKM_AES_GCM", "AES", "128/256-bit keys; qualified examples use 96-bit nonces and 128-bit tags"},
	0x2109: {"AES key wrapping", "CKM_AES_KEY_WRAP", "AES", "RFC 3394, default IV"},
	0x210a: {"AES key wrapping with padding", "CKM_AES_KEY_WRAP_PAD", "AES", "RFC 5649, default IV"},
}

func DescribeMechanism(id uint64) MechanismDescription {
	hex := fmt.Sprintf("0x%08X", id)
	if d, ok := mechanismCatalog[id]; ok {
		return MechanismDescription{id, hex, d[0], d[1], d[2], d[3]}
	}
	return MechanismDescription{id, hex, "Unknown mechanism (" + hex + ")", "", "Unknown", "Unqualified; no catalog entry"}
}
func KeyTypeName(id uint) string {
	if name, ok := map[uint]string{0: "RSA", 1: "DSA", 2: "DH", 3: "EC", 4: "X9.42 DH", 0x10: "Generic secret", 0x1f: "AES", 0x2b: "SHA-256 HMAC", 0x2c: "SHA-384 HMAC", 0x46: "LMS", 0x47: "XMSS", 0x49: "ML-KEM", 0x4a: "ML-DSA"}[id]; ok {
		return name
	}
	return fmt.Sprintf("Unknown key type (0x%08X)", id)
}
