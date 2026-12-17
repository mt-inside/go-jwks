package jwks

import (
	"crypto/ecdh"
	"crypto/rand"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDetermineLenE(t *testing.T) {
	cases := []struct {
		e        int
		expected uint
	}{
		{3, 1},
		{5, 1},
		{17, 1},
		{257, 3},
		{65537, 3},
		{1000000, strconv.IntSize / 8},
	}

	for _, cse := range cases {
		got := determineLenE(cse.e)
		require.Equal(t, cse.expected, got, "Field len calculation for E==%d", cse.e)
	}
}

func TestPublicKeyTypes(t *testing.T) {
	var err error

	_, err = PEM2JWK([]byte(rsaPubPEM))
	require.NoError(t, err)

	_, err = PEM2JWK([]byte(ecdsaPubPEM))
	require.NoError(t, err)

	_, err = PEM2JWK([]byte(ed25519PubPEM))
	require.NoError(t, err)

	_, err = PEM2JWK([]byte(x25519PubPEM))
	require.NoError(t, err)

	p256Ecdh, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, err = Key2JWK(p256Ecdh.PublicKey())
	require.ErrorContains(t, err, "only supported on X25519")

	_, err = PEM2JWK([]byte(ed448PubPEM))
	require.ErrorContains(t, err, "DER block does not encode a recognised cryptographic object")

	_, err = PEM2JWK([]byte(x448PubPEM))
	require.ErrorContains(t, err, "DER block does not encode a recognised cryptographic object")
}

func TestRsaPublicKeyUnmarshal(t *testing.T) {
	// have the key as pem-encoded, parse it in, compare to text source
}

func TestJWKParseErrors(t *testing.T) {
	cases := []struct {
		name string
		jwk  string
		err  string
	}{
		{"OKP unsupported curve", `{"kty":"OKP","crv":"Ed448","x":"AA"}`, "unsupported OKP curve Ed448"},
		{"Ed25519 x bad base64", `{"kty":"OKP","crv":"Ed25519","x":"!!"}`, "field x: illegal base64"},
		{"Ed25519 x wrong length", `{"kty":"OKP","crv":"Ed25519","x":"AAAA"}`, "field x: 3 bytes long; must be 32"},
		{"Ed25519 d wrong length", `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"AAAA"}`, "field d: 3 bytes long; must be 32"},
		{"Ed25519 d doesn't match x", `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, "d does not correspond to public key x"},
		{"X25519 x wrong length", `{"kty":"OKP","crv":"X25519","x":"AAAA"}`, "field x: 3 bytes long; must be 32"},
		{"X25519 d doesn't match x", `{"kty":"OKP","crv":"X25519","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo","d":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, "d does not correspond to public key x"},
	}

	for _, cse := range cases {
		_, err := JWK2Key([]byte(cse.jwk))
		require.ErrorContains(t, err, cse.err, cse.name)
	}
}
