// Package jwtmldsa adds the ML-DSA JWS algorithms (RFC 9964) to github.com/golang-jwt/jwt/v5.
//
// Importing it registers ML-DSA-44, ML-DSA-65, and ML-DSA-87 with golang-jwt, so tokens with those alg values can be parsed and verified:
//
//	import _ "github.com/mt-inside/go-jwks/jwtmldsa"
//
// Verification keys are *mldsa.PublicKey, as returned by go-jwks for AKP JWKs, and by crypto/x509 for PEMs.
// Signing keys are *mldsa.PrivateKey, or any crypto.Signer whose public key is an *mldsa.PublicKey.
package jwtmldsa

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// SigningMethodMLDSA implements jwt.SigningMethod for one ML-DSA parameter set.
type SigningMethodMLDSA struct {
	Name   string
	Params mldsa.Parameters
}

var (
	SigningMethodMLDSA44 = &SigningMethodMLDSA{"ML-DSA-44", mldsa.MLDSA44()}
	SigningMethodMLDSA65 = &SigningMethodMLDSA{"ML-DSA-65", mldsa.MLDSA65()}
	SigningMethodMLDSA87 = &SigningMethodMLDSA{"ML-DSA-87", mldsa.MLDSA87()}
)

func init() {
	for _, m := range []*SigningMethodMLDSA{SigningMethodMLDSA44, SigningMethodMLDSA65, SigningMethodMLDSA87} {
		jwt.RegisterSigningMethod(m.Alg(), func() jwt.SigningMethod { return m })
	}
}

func (m *SigningMethodMLDSA) Alg() string {
	return m.Name
}

// Verify implements token verification for the SigningMethod.
// key must be an *mldsa.PublicKey with the same parameter set as the method.
func (m *SigningMethodMLDSA) Verify(signingString string, sig []byte, key any) error {
	pubKey, ok := key.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: %s verify expects *mldsa.PublicKey, not %T", jwt.ErrInvalidKeyType, m.Name, key)
	}
	if pubKey.Parameters() != m.Params {
		return fmt.Errorf("%w: %s verify given a %s key", jwt.ErrInvalidKey, m.Name, pubKey.Parameters())
	}

	// RFC 9964: the context MUST be empty
	// Error is returned bare, like golang-jwt's own methods; its parser wraps it in ErrTokenSignatureInvalid
	return mldsa.Verify(pubKey, []byte(signingString), sig, &mldsa.Options{})
}

// Sign implements token signing for the SigningMethod.
// key must be a crypto.Signer (eg *mldsa.PrivateKey) whose public key is an *mldsa.PublicKey with the same parameter set as the method.
func (m *SigningMethodMLDSA) Sign(signingString string, key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: %s sign expects a crypto.Signer, not %T", jwt.ErrInvalidKeyType, m.Name, key)
	}
	pubKey, ok := signer.Public().(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s sign expects an ML-DSA key, not %T", jwt.ErrInvalidKeyType, m.Name, signer.Public())
	}
	if pubKey.Parameters() != m.Params {
		return nil, fmt.Errorf("%w: %s sign given a %s key", jwt.ErrInvalidKey, m.Name, pubKey.Parameters())
	}

	// RFC 9964: the context MUST be empty
	return signer.Sign(rand.Reader, []byte(signingString), &mldsa.Options{})
}
