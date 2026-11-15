package control

import "fmt"

// CheckCryptoProfile runs before any store access or cryptographic service.
// Bounded provider experiments do not establish an approved HSM profile.
func CheckCryptoProfile(profile string) error {
	switch profile {
	case "", "legacy":
		return nil
	case "fips140-3-l1":
		return fmt.Errorf("FIPS_PROFILE_NOT_QUALIFIED: Level 1 admission is blocked pending engine routing, service, entropy, recovery and operating-environment qualification")
	default:
		return fmt.Errorf("UNSUPPORTED_CRYPTO_PROFILE: select legacy or complete the qualification gate for the requested profile")
	}
}
