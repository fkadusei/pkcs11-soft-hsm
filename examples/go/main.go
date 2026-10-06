// Standard PKCS#11 example: key custody stays behind the configured module.
package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"github.com/miekg/pkcs11"
	"math/big"
	"os"
	"strings"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	module := os.Getenv("HSM_PKCS11_MODULE")
	if module == "" {
		module = "/opt/p11-kit-client.so"
	}
	pin, err := os.ReadFile(os.Getenv("HSM_PIN_FILE"))
	if err != nil {
		return fmt.Errorf("set HSM_PIN_FILE to a private PIN file")
	}
	p := pkcs11.New(module)
	if p == nil {
		return fmt.Errorf("module unavailable")
	}
	defer p.Destroy()
	if err = p.Initialize(); err != nil {
		return err
	}
	defer p.Finalize()
	slots, err := p.GetSlotList(true)
	if err != nil {
		return err
	}
	var slot uint
	found := false
	for _, s := range slots {
		i, e := p.GetTokenInfo(s)
		if e == nil && strings.TrimSpace(i.Label) == os.Getenv("HSM_TOKEN_LABEL") {
			slot = s
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("set HSM_TOKEN_LABEL to an initialized token label")
	}
	h, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return err
	}
	defer p.CloseSession(h)
	if err = p.Login(h, pkcs11.CKU_USER, strings.TrimSuffix(strings.TrimSuffix(string(pin), "\n"), "\r")); err != nil {
		return err
	}
	defer p.Logout(h)
	pub, priv, err := p.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, nil)}, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_MODULUS_BITS, 2048), pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true), pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false)}, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_SIGN, true), pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false)})
	if err != nil {
		return err
	}
	defer p.DestroyObject(h, pub)
	defer p.DestroyObject(h, priv)
	message := []byte("HSM Lab: independently verified Go signature")
	if err = p.SignInit(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_SHA256_RSA_PKCS, nil)}, priv); err != nil {
		return err
	}
	sig, err := p.Sign(h, message)
	if err != nil {
		return err
	}
	attrs, err := p.GetAttributeValue(h, pub, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_MODULUS, nil), pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, nil)})
	if err != nil {
		return err
	}
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(attrs[0].Value), E: int(new(big.Int).SetBytes(attrs[1].Value).Int64())}
	digest := sha256.Sum256(message)
	if err = rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return err
	}
	wrong := sha256.Sum256([]byte("modified"))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, wrong[:], sig) == nil {
		return fmt.Errorf("modified signature unexpectedly accepted")
	}
	fmt.Println("PASS Go PKCS#11 signing; independent verification and modified-message rejection")
	return nil
}
