package jwks

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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
		{"EC point not on curve", `{"kty":"EC","crv":"P-256","x":"sQQ9AIYMbDafWOjCZnQghRQ_ZoY7g5T5JELrQ3C92Fs","y":"AQ"}`, "point not on curve"},
		{"EC x too long", `{"kty":"EC","crv":"P-256","x":"sQQ9AIYMbDafWOjCZnQghRQ_ZoY7g5T5JELrQ3C92FsAAAA","y":"Bi_dWOfEF8QMnxcrQCU41tKU9dK8RbatSwNTGflCpQ4"}`, "field x: 35 bytes long; must be 32"},
		{"EC d doesn't match x, y", `{"kty":"EC","crv":"P-256","x":"sQQ9AIYMbDafWOjCZnQghRQ_ZoY7g5T5JELrQ3C92Fs","y":"Bi_dWOfEF8QMnxcrQCU41tKU9dK8RbatSwNTGflCpQ4","d":"AQ"}`, "d does not correspond to public key x, y"},
		{"OKP unsupported curve", `{"kty":"OKP","crv":"Ed448","x":"AA"}`, "unsupported OKP curve Ed448"},
		{"Ed25519 x bad base64", `{"kty":"OKP","crv":"Ed25519","x":"!!"}`, "field x: illegal base64"},
		{"Ed25519 x wrong length", `{"kty":"OKP","crv":"Ed25519","x":"AAAA"}`, "field x: 3 bytes long; must be 32"},
		{"Ed25519 d wrong length", `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"AAAA"}`, "field d: 3 bytes long; must be 32"},
		{"Ed25519 d doesn't match x", `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, "d does not correspond to public key x"},
		{"X25519 x wrong length", `{"kty":"OKP","crv":"X25519","x":"AAAA"}`, "field x: 3 bytes long; must be 32"},
		{"X25519 d doesn't match x", `{"kty":"OKP","crv":"X25519","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo","d":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, "d does not correspond to public key x"},
		{"AKP missing alg", `{"kty":"AKP","pub":"AA"}`, "AKP keys must have an alg"},
		{"AKP unsupported alg", `{"kty":"AKP","alg":"ML-KEM-768","pub":"AA"}`, "unsupported AKP algorithm ML-KEM-768"},
		{"ML-DSA pub wrong length", `{"kty":"AKP","alg":"ML-DSA-65","pub":"AAAA"}`, "field pub: 3 bytes long; must be 1952"},
		{"ML-DSA priv doesn't match pub", `{"kty":"AKP","alg":"ML-DSA-44","pub":"` + mldsa44RFCPub + `","priv":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, "priv does not correspond to public key pub"},
	}

	for _, cse := range cases {
		_, err := JWK2Key([]byte(cse.jwk))
		require.ErrorContains(t, err, cse.err, cse.name)
	}
}

// The JWK from RFC 9964 Appendix A.1, verbatim. pub is the ML-DSA-44 public key derived from the all-zeros seed.
const mldsa44RFCPub = "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ"
const mldsa44RFCJWK = `{"kid":"T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o","kty":"AKP","alg":"ML-DSA-44","pub":"` + mldsa44RFCPub + `","priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`

func TestMldsaRFCVector(t *testing.T) {
	j := &JWK{}
	require.NoError(t, j.UnmarshalJSON([]byte(mldsa44RFCJWK)))
	require.Equal(t, "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o", j.KeyID)

	privKey, ok := j.Key.(*mldsa.PrivateKey)
	require.True(t, ok, "expected *mldsa.PrivateKey, got %T", j.Key)
	require.Equal(t, mldsa.MLDSA44(), privKey.PublicKey().Parameters())

	rendered, err := j.MarshalJSON()
	require.NoError(t, err)
	require.JSONEq(t, mldsa44RFCJWK, string(rendered))
}

func TestMldsaRoundTrip(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		privKey, err := mldsa.GenerateKey(params)
		require.NoError(t, err)

		for _, key := range []any{privKey, privKey.PublicKey()} {
			rendered, err := Key2JWK(key)
			require.NoError(t, err)
			require.Contains(t, rendered, `"alg":"`+params.String()+`"`)

			back, err := JWK2Key([]byte(rendered))
			require.NoError(t, err)
			if KeyIsPrivate(key) {
				require.True(t, privKey.Equal(back), "%s %T didn't round-trip", params, key)
			} else {
				require.True(t, privKey.PublicKey().Equal(back), "%s %T didn't round-trip", params, key)
			}
		}
	}
}

// RFC 7518 requires EC coordinates and d to be full-length. Earlier versions of this library stripped leading zeros, so those are accepted on input.
func TestEcdsaFixedLength(t *testing.T) {
	var key *ecdsa.PrivateKey
	for {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		if b, _ := key.PublicKey.Bytes(); b[1] == 0 { // x has a leading zero byte; 1 in 256 keys
			break
		}
	}

	rendered, err := Key2JWK(&key.PublicKey)
	require.NoError(t, err)
	fields := ecdsaPublicKeyFields{}
	require.NoError(t, json.Unmarshal([]byte(rendered), &fields))
	x, err := base64.RawURLEncoding.DecodeString(fields.X)
	require.NoError(t, err)
	require.Len(t, x, 32, "x must be full-length")

	fields.X = base64.RawURLEncoding.EncodeToString(x[1:]) // As earlier versions rendered it
	stripped, err := json.Marshal(fields)
	require.NoError(t, err)
	back, err := JWK2Key(stripped)
	require.NoError(t, err)
	require.True(t, key.PublicKey.Equal(back), "stripped x didn't parse to the same key")
}

func TestRsaAlg(t *testing.T) {
	const n = `"n":"8iGXpjwlnRJCVSaROlgQpPYGpCK4aMztJOPISheg_DiL1hZ0c0oqXSjeByHop0eCwJI64SIu8l-Q5bp-3ZYHE53JlaVdU6rMZUDKv1zZpKpVcPec8X6RilTz8EuSMOSsOVn5O6vi8FqXAjRvlJW0onOOLPhYDDfzQmz8TX65vAcoRKQ4HsSidL-lw56HRxBFeGWjqmJdxgtBqVWJWvoQ-6UUrdUqm6GLkiRjAEQHjLS7xduWbJH33tQXCBu7ScvPVEFZhqpV8OcP_xEgs1hYiYz_foMc8QveOhEo4k1nSX2mjW6CBViDY8HXy1fPlamGExmYpkTmxb09uJLdnUxjuQ","e":"AQAB"`

	for _, alg := range []string{``, `"alg":"RS256",`, `"alg":"PS512",`, `"alg":"RSA-OAEP",`} {
		_, err := JWK2Key([]byte(`{"kty":"RSA",` + alg + n + `}`))
		require.NoError(t, err, "alg: %s", alg)
	}
}
