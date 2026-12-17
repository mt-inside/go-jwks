package jwks

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TODO
// * Test decoder with https://www.googleapis.com/oauth2/v3/certs
// * test jwks parse & verify a jwt sig by lookup kid in map (code from httplog, but don't do the network fetches)

var publics = []struct {
	pem  []byte
	jwks string
}{
	// RSA Public 2048
	{
		pem: []byte(`-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA8iGXpjwlnRJCVSaROlgQ
pPYGpCK4aMztJOPISheg/DiL1hZ0c0oqXSjeByHop0eCwJI64SIu8l+Q5bp+3ZYH
E53JlaVdU6rMZUDKv1zZpKpVcPec8X6RilTz8EuSMOSsOVn5O6vi8FqXAjRvlJW0
onOOLPhYDDfzQmz8TX65vAcoRKQ4HsSidL+lw56HRxBFeGWjqmJdxgtBqVWJWvoQ
+6UUrdUqm6GLkiRjAEQHjLS7xduWbJH33tQXCBu7ScvPVEFZhqpV8OcP/xEgs1hY
iYz/foMc8QveOhEo4k1nSX2mjW6CBViDY8HXy1fPlamGExmYpkTmxb09uJLdnUxj
uQIDAQAB
-----END PUBLIC KEY-----
`),
		jwks: `{"keys":[{"kty":"RSA","alg":"RS256","n":"8iGXpjwlnRJCVSaROlgQpPYGpCK4aMztJOPISheg_DiL1hZ0c0oqXSjeByHop0eCwJI64SIu8l-Q5bp-3ZYHE53JlaVdU6rMZUDKv1zZpKpVcPec8X6RilTz8EuSMOSsOVn5O6vi8FqXAjRvlJW0onOOLPhYDDfzQmz8TX65vAcoRKQ4HsSidL-lw56HRxBFeGWjqmJdxgtBqVWJWvoQ-6UUrdUqm6GLkiRjAEQHjLS7xduWbJH33tQXCBu7ScvPVEFZhqpV8OcP_xEgs1hYiYz_foMc8QveOhEo4k1nSX2mjW6CBViDY8HXy1fPlamGExmYpkTmxb09uJLdnUxjuQ","e":"AQAB"}]}`,
	},

	// RSA Public 8192
	{
		pem: []byte(`-----BEGIN PUBLIC KEY-----
MIIEIjANBgkqhkiG9w0BAQEFAAOCBA8AMIIECgKCBAEAwewyATYbIBH44YpX9mTB
K5wn7t+Si9EDy2HBmXeY0QDMOcUoxTwfqjuUOd+tzuOq9wRBKzou/LN7Ow055ZMP
blc5Cjaaus+IkI/Ft9tHRHI6k89M3hLKoLT4j4yJlgFb+K2+pAhPE1JV4iE8w0Ek
jdHSMZEDPojlMqnfu0q+AJBBW8Qzku2T3OQbZIyHfnFnuJKODF/ezw/m3pdCkrCk
rvDyro2H5XVUGiFAUB61aTCBPnuF920MI1ZwCyrC8Le4t5vRndghrB68ZiE7bnqF
vXV3pKVeW/+RF+GzI0TooIF9tjlHqiXUN74GhRSjkoGyX9NTVJHkaB8UX40wQD9D
+GbaI0PWhgZCQCHxoi+et+v+ovxeJ3gAbCMvslcMjGO87RbsWxchx/6DuiyWcnBi
JNjW+/u0ILp/g9kNp58ivFy37hx0r0xtOreD9RN3YFpqkCf+RijQcnmSu/xOYboc
We9iyglXE4Kl4MPfTSpTG/RDKR4hduraTZ3iOh3FK+7kQfAzV0VWUdHkhEsjMHPY
b18w4SI//x48Rq+pyO2zKMCgr1DdFpSpOM+9UPnfDzDrVw2zCiSfuKNcVWdq2A8e
OWo+vMNiRtQnF+//iRtjr4M8g+dP4buNs9p30Yo0wa5Omndtxo39OJvIA5oaQfHO
HL2fJGS12N4S5U8RzpoiOmGxGX1tmqfihan8MRmWeGgMwURFBDbiYkIykAuytt3G
vw/0Y3F2DnjnLJBai5ceZBYErNtgs30p0QoNIyvQZ1Qli+97f9bJT2BkuuHS/bfd
SZUc0V8vpvzfIkERAD4CuTm+FwIpQZ4pLjK9u7zsDWIQMyW3JYe5ATODgC68ij4F
lehyaOIs4FZrkOJ6mTlbNg7DwKkRdtlzCzCzxQ1Jz3mh0NcQKTu2a80x4G5C2/sK
uetY078dm5pEhuIi89OcKATKUAe5Ld3kUfFW1FCTtVwSpBxkSzqDE8fyTmnnJicd
fBmGgpZ3/HgoxMtMZ+a8SdTLbBe8xD9Zl72bLVaDaZoNGA7Ki8P9XeYFypARrjjf
/YtbeXXsmw8HiLnyz/AvNLDFkc9o3gZSJaGLBzp0mrdMPfbE/qTn03t/TOt7AUi+
HC4L/X20qkzrsD+amCE0X6Jt2ImEpCr6EExMmaWuYSvhLXK0r0Fy5TIHrZoauRFu
VTJF6CqTltX9dOtFRVFTb46WvK+dWcVDyhjP1FPI1FEO0kDKR6nVfz+GqCAtK/GN
YfeDABmeY5hl4Ejsr8W+kYg9xGP/W5MOksoGwkldzp2OH0L+IitN94raks52iaZ6
qsu7s5yKxDsZpgVKCTDkN7l29ij5GdCBofp4WCoYs8lN98rDhUcpxdDs/k3OF56N
YwIDAQAB
-----END PUBLIC KEY-----
`),
		jwks: `{"keys":[{"kty":"RSA","alg":"RS1024","n":"wewyATYbIBH44YpX9mTBK5wn7t-Si9EDy2HBmXeY0QDMOcUoxTwfqjuUOd-tzuOq9wRBKzou_LN7Ow055ZMPblc5Cjaaus-IkI_Ft9tHRHI6k89M3hLKoLT4j4yJlgFb-K2-pAhPE1JV4iE8w0EkjdHSMZEDPojlMqnfu0q-AJBBW8Qzku2T3OQbZIyHfnFnuJKODF_ezw_m3pdCkrCkrvDyro2H5XVUGiFAUB61aTCBPnuF920MI1ZwCyrC8Le4t5vRndghrB68ZiE7bnqFvXV3pKVeW_-RF-GzI0TooIF9tjlHqiXUN74GhRSjkoGyX9NTVJHkaB8UX40wQD9D-GbaI0PWhgZCQCHxoi-et-v-ovxeJ3gAbCMvslcMjGO87RbsWxchx_6DuiyWcnBiJNjW-_u0ILp_g9kNp58ivFy37hx0r0xtOreD9RN3YFpqkCf-RijQcnmSu_xOYbocWe9iyglXE4Kl4MPfTSpTG_RDKR4hduraTZ3iOh3FK-7kQfAzV0VWUdHkhEsjMHPYb18w4SI__x48Rq-pyO2zKMCgr1DdFpSpOM-9UPnfDzDrVw2zCiSfuKNcVWdq2A8eOWo-vMNiRtQnF-__iRtjr4M8g-dP4buNs9p30Yo0wa5Omndtxo39OJvIA5oaQfHOHL2fJGS12N4S5U8RzpoiOmGxGX1tmqfihan8MRmWeGgMwURFBDbiYkIykAuytt3Gvw_0Y3F2DnjnLJBai5ceZBYErNtgs30p0QoNIyvQZ1Qli-97f9bJT2BkuuHS_bfdSZUc0V8vpvzfIkERAD4CuTm-FwIpQZ4pLjK9u7zsDWIQMyW3JYe5ATODgC68ij4FlehyaOIs4FZrkOJ6mTlbNg7DwKkRdtlzCzCzxQ1Jz3mh0NcQKTu2a80x4G5C2_sKuetY078dm5pEhuIi89OcKATKUAe5Ld3kUfFW1FCTtVwSpBxkSzqDE8fyTmnnJicdfBmGgpZ3_HgoxMtMZ-a8SdTLbBe8xD9Zl72bLVaDaZoNGA7Ki8P9XeYFypARrjjf_YtbeXXsmw8HiLnyz_AvNLDFkc9o3gZSJaGLBzp0mrdMPfbE_qTn03t_TOt7AUi-HC4L_X20qkzrsD-amCE0X6Jt2ImEpCr6EExMmaWuYSvhLXK0r0Fy5TIHrZoauRFuVTJF6CqTltX9dOtFRVFTb46WvK-dWcVDyhjP1FPI1FEO0kDKR6nVfz-GqCAtK_GNYfeDABmeY5hl4Ejsr8W-kYg9xGP_W5MOksoGwkldzp2OH0L-IitN94raks52iaZ6qsu7s5yKxDsZpgVKCTDkN7l29ij5GdCBofp4WCoYs8lN98rDhUcpxdDs_k3OF56NYw","e":"AQAB"}]}`,
	},

	// ECDSA Public P-256
	{
		pem: []byte(`-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsQQ9AIYMbDafWOjCZnQghRQ/ZoY7
g5T5JELrQ3C92FsGL91Y58QXxAyfFytAJTjW0pT10rxFtq1LA1MZ+UKlDg==
-----END PUBLIC KEY-----
`),
		jwks: `{"keys":[{"kty":"EC","crv":"P-256","x":"sQQ9AIYMbDafWOjCZnQghRQ_ZoY7g5T5JELrQ3C92Fs","y":"Bi_dWOfEF8QMnxcrQCU41tKU9dK8RbatSwNTGflCpQ4"}]}`,
	},

	// Ed25519 Public (RFC 8037 A.2)
	{
		pem: []byte(`-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=
-----END PUBLIC KEY-----
`),
		jwks: `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`,
	},

	// X25519 Public (RFC 7748 6.1 Alice)
	{
		pem: []byte(`-----BEGIN PUBLIC KEY-----
MCowBQYDK2VuAyEAhSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=
-----END PUBLIC KEY-----
`),
		jwks: `{"keys":[{"kty":"OKP","crv":"X25519","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"}]}`,
	},

	// ML-DSA-44 Public (RFC 9964 A.1)
	{
		pem: []byte(`-----BEGIN PUBLIC KEY-----
MIIFMjALBglghkgBZQMEAxEDggUhALpx+fZOEbrrWPqcb7tuFOYfGGQ9q0lbR1Oa
kWbKAZgTHET4JrvVbjTlXbXl4tczSF456iYPxgAMXqS6gNNFXN5TtG80SCrt/VRQ
/C4bpPJdFfnBRCQvs5u1IocYkDDFBJjhcXt8dYsZCmdI6pqj96yq8sfLUm7XF8n3
muuEIU+lzY3tkqDD+hVYgQ8SxwUKNncI0ZbNJOWvl0kErtjkzohy6GlrC3vKUORS
zX0w6ppK2sAxHWcsa96EliQLB0MUY3CIlc2br8MWMtc5dkk4j9r8v30wWj3ppJXs
p0M6j4O6DwslxBPG45yW631pGzTTfON/HurRzyF+Je807s8/fGD4S47f3ehAXU+D
JXbGHvmOCi8o2hh3AJU5JPaGuUYUcFvPU9M/7dQ0jt3b3yi1Bl4fIHdQQ+hc+TH4
KReTY6Gn50BKg47AAIawl2OG/mN8mCRHV+P3ad3URnRxv61nD5oF+CRu5Qp7Hq+H
/EBpw64qogMyWBF3kvC81J4IP9G8dJar/ynMlOSGiyEhTtMWUlOZphD73UqA58gH
FfKVeOKoS7QL3dvZ9HoRtufaEYobZY01norvVetGtTdrW2VZeZhKkivuv8WbzWAN
UwnczXLb8Hh9uLp1e1N8Hq/VwPUOpLyVg1SeKCmkLCjKwkjJbXgSTEcVmxiu3XVK
uhexnUMPt49jPqnSb1SpvVD42Pa3NZT4KJdufqCcU7u58RpWyVB/uJuaXrwDejcm
epX4W41kypcZKxCmb0F7P2H+nKVxMKSP2SXq4qtVAtVxyKUZA8HTmPTB92p+EXQ5
dq/bxpfyMJSjzXYf+Whd4y4J+zwordRTSQMAvHyJ3AF4AJYHFyKUV3XyZOGwYjvP
RhnHEsg4dhIF2HaRt17zYBlsu56bkqDUxO1iMm5QJNd1ELjuLHQmzCLq4gncnxO9
5r8I9ecYG9O0WUULRRpRU5pxXCHWfdMw61lw2wDZ7b+ygisDb6E7r+uG2Nx4hm4/
jUPlPXjMpVlab6+Ia13BEvHPStz6h1gA2QtIiDr5cxb+FQaHP8FX5XDqy/0iKGjR
QjQQGWavtr+ZQIKSU6lTraifx1a2qEn3CsuYOOafqlC7p14+icKttX6G0IirmwSi
jmcHCRciQ+xeAAilzq8/hyL0hzAllv/XVa0bgqScNLNGlRW0aqKQzYbuOOp6m+Px
A2EDNbUxzKMz3f4ysUUQ9LB++V/GaE6MRUqSwQ27XVnHp8Y/swX+iBln2Z5mnrYy
hAWCVgu0A0MdQPdaSVSQhIIngpKCH06pHkLnj6SMruPINhRtz9c40RfpLpoVE30o
6OaktGImUMtBNQTLOjNdRL7sV0bBwpSx6MuZy2CNko+M41Y2MsUh8j0TxhqPYcAd
+Mlsc2DbTzxoql0v3TQqYv80WcEWOJQhq0PoWExFiCtQ5uTpbbbwuP3okNXb+tzY
hpC0SeZCQN2yAjdH8wg2PjAap3dXFp/GFQYo1ZILWqGrHIy/RMsA4CXXh51ytHnj
r1MRx4VyVZDanIm5/DuEUHaVVOtE0gProruu+crSI3ARwupE7/APKZpI/+KMqT3f
hfdmCCQu+NbMJGEKHiB4/KxPk4XDFJBeyqguVTkW2U0afB7GUqoIiXCD2qLrsXdf
vEca4nd315BOqfG5K8rD2KMVhCYIe2RbEQjw1l/sk3icBTdDyhT9Y9BemLZS3yuc
L/nOBfGUBwP/snP4Dg4nMuyplg2YG0z9O3u4BFs8ODBUa53Y2w0=
-----END PUBLIC KEY-----
`),
		jwks: `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ"}]}`,
	},

	// Multiple
	{
		pem: []byte(`-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA8iGXpjwlnRJCVSaROlgQ
pPYGpCK4aMztJOPISheg/DiL1hZ0c0oqXSjeByHop0eCwJI64SIu8l+Q5bp+3ZYH
E53JlaVdU6rMZUDKv1zZpKpVcPec8X6RilTz8EuSMOSsOVn5O6vi8FqXAjRvlJW0
onOOLPhYDDfzQmz8TX65vAcoRKQ4HsSidL+lw56HRxBFeGWjqmJdxgtBqVWJWvoQ
+6UUrdUqm6GLkiRjAEQHjLS7xduWbJH33tQXCBu7ScvPVEFZhqpV8OcP/xEgs1hY
iYz/foMc8QveOhEo4k1nSX2mjW6CBViDY8HXy1fPlamGExmYpkTmxb09uJLdnUxj
uQIDAQAB
-----END PUBLIC KEY-----
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsQQ9AIYMbDafWOjCZnQghRQ/ZoY7
g5T5JELrQ3C92FsGL91Y58QXxAyfFytAJTjW0pT10rxFtq1LA1MZ+UKlDg==
-----END PUBLIC KEY-----
`),
		jwks: `{"keys":[{"kty":"RSA","alg":"RS256","n":"8iGXpjwlnRJCVSaROlgQpPYGpCK4aMztJOPISheg_DiL1hZ0c0oqXSjeByHop0eCwJI64SIu8l-Q5bp-3ZYHE53JlaVdU6rMZUDKv1zZpKpVcPec8X6RilTz8EuSMOSsOVn5O6vi8FqXAjRvlJW0onOOLPhYDDfzQmz8TX65vAcoRKQ4HsSidL-lw56HRxBFeGWjqmJdxgtBqVWJWvoQ-6UUrdUqm6GLkiRjAEQHjLS7xduWbJH33tQXCBu7ScvPVEFZhqpV8OcP_xEgs1hYiYz_foMc8QveOhEo4k1nSX2mjW6CBViDY8HXy1fPlamGExmYpkTmxb09uJLdnUxjuQ","e":"AQAB"},{"kty":"EC","crv":"P-256","x":"sQQ9AIYMbDafWOjCZnQghRQ_ZoY7g5T5JELrQ3C92Fs","y":"Bi_dWOfEF8QMnxcrQCU41tKU9dK8RbatSwNTGflCpQ4"}]}`,
	},
}

var mixeds = []struct {
	pem  []byte
	jwks string
}{
	// RSA Public 2048
	// ECDSA Public P-256
	// ECDSA Private P-256, in pkcs8
	{
		pem: []byte(`-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA8iGXpjwlnRJCVSaROlgQ
pPYGpCK4aMztJOPISheg/DiL1hZ0c0oqXSjeByHop0eCwJI64SIu8l+Q5bp+3ZYH
E53JlaVdU6rMZUDKv1zZpKpVcPec8X6RilTz8EuSMOSsOVn5O6vi8FqXAjRvlJW0
onOOLPhYDDfzQmz8TX65vAcoRKQ4HsSidL+lw56HRxBFeGWjqmJdxgtBqVWJWvoQ
+6UUrdUqm6GLkiRjAEQHjLS7xduWbJH33tQXCBu7ScvPVEFZhqpV8OcP/xEgs1hY
iYz/foMc8QveOhEo4k1nSX2mjW6CBViDY8HXy1fPlamGExmYpkTmxb09uJLdnUxj
uQIDAQAB
-----END PUBLIC KEY-----
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsQQ9AIYMbDafWOjCZnQghRQ/ZoY7
g5T5JELrQ3C92FsGL91Y58QXxAyfFytAJTjW0pT10rxFtq1LA1MZ+UKlDg==
-----END PUBLIC KEY-----
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgvw58OTuD3Y9sxa6B
s7zoo+14+J0IiA20ioMpG1YW8n6hRANCAASxBD0AhgxsNp9Y6MJmdCCFFD9mhjuD
lPkkQutDcL3YWwYv3VjnxBfEDJ8XK0AlONbSlPXSvEW2rUsDUxn5QqUO
-----END PRIVATE KEY-----
`),
		jwks: `{"keys":[{"kty":"RSA","alg":"RS256","n":"8iGXpjwlnRJCVSaROlgQpPYGpCK4aMztJOPISheg_DiL1hZ0c0oqXSjeByHop0eCwJI64SIu8l-Q5bp-3ZYHE53JlaVdU6rMZUDKv1zZpKpVcPec8X6RilTz8EuSMOSsOVn5O6vi8FqXAjRvlJW0onOOLPhYDDfzQmz8TX65vAcoRKQ4HsSidL-lw56HRxBFeGWjqmJdxgtBqVWJWvoQ-6UUrdUqm6GLkiRjAEQHjLS7xduWbJH33tQXCBu7ScvPVEFZhqpV8OcP_xEgs1hYiYz_foMc8QveOhEo4k1nSX2mjW6CBViDY8HXy1fPlamGExmYpkTmxb09uJLdnUxjuQ","e":"AQAB"},{"kty":"EC","crv":"P-256","x":"sQQ9AIYMbDafWOjCZnQghRQ_ZoY7g5T5JELrQ3C92Fs","y":"Bi_dWOfEF8QMnxcrQCU41tKU9dK8RbatSwNTGflCpQ4"},{"kty":"EC","crv":"P-256","x":"sQQ9AIYMbDafWOjCZnQghRQ_ZoY7g5T5JELrQ3C92Fs","y":"Bi_dWOfEF8QMnxcrQCU41tKU9dK8RbatSwNTGflCpQ4","d":"vw58OTuD3Y9sxa6Bs7zoo-14-J0IiA20ioMpG1YW8n4"}]}`,
	},
}

var privates = []struct {
	pem  []byte
	jwks string
}{
	// RSA Private 1024
	{
		pem: []byte(`-----BEGIN PRIVATE KEY-----
MIICeAIBADANBgkqhkiG9w0BAQEFAASCAmIwggJeAgEAAoGBAK9yHSgSapN62QkL
BwPUSuW/+aDSFCS259j0HxxiP9OysKuX5VgMWJT0gsfWU91bwGb+mu4QMjJOKTOA
kIHCmh0BTe1Bo5lF1841EkPSNxDsl8nbANpata1NKc3qxl3cLEpDA/2gLqmxFTn0
mmI6fEuFHt+1e5+TLFhtjvG5LOedAgMBAAECgYEAqBeHA8uRPLeolVdxYyPUlob1
3jUog3ySaXSLEiC30lYTmnOvkkpR3HTfkCMyupSbpJIvUgNGdJgaNXPp/8i46ZW4
W6Yax4mUbFEndzRJjaBstCzPU7a+PlvTcKMq9wOl/Mng3kq6UZycRd1hkI7k8Ko/
bEGYW1TUbkbbwNMhPakCQQDmmLd7wJ4K7f4qF7Tj8+ZuFoSdxdFJUAze94BKuVo5
5FCjzpeIaFDCpr/f6PQfkldsEm6VBxiPNkt4grZvCi7rAkEAwsYI39CtPgMXS7MB
CoWIeJNWcDROXJx1fYbzILeOzG0KyXcBqvaPw6vsutQPoyOv0XRltPCldVJA3pln
7ADxlwJAcDtZ6kBYa2dj8eax4tR9jY0mJIf4EZ+FdCuv5C6MTGrkGKXfOMPUsrhn
4LnHv2oBZJcf/SaD/IfneZLc6fRh2wJBAJQN5wcC3/2oadfgDOWLla5aCTWnfP2G
7QRrRXrULRcVuEJmVP05CRUrJfrqYayX3vjvarR8zLj+ulK697T9DqcCQQCqnvRc
G56ttnV6XhPgu91nxp/kD5ZpeVHjOOXcR1D6zoInp61pNnwwS0JnPTE2SZcN3Lvl
Vp6eelghdiQWYJaL
-----END PRIVATE KEY-----
`),
		jwks: `{"keys":[{"kty":"RSA","alg":"RS128","n":"r3IdKBJqk3rZCQsHA9RK5b_5oNIUJLbn2PQfHGI_07Kwq5flWAxYlPSCx9ZT3VvAZv6a7hAyMk4pM4CQgcKaHQFN7UGjmUXXzjUSQ9I3EOyXydsA2lq1rU0pzerGXdwsSkMD_aAuqbEVOfSaYjp8S4Ue37V7n5MsWG2O8bks550","e":"AQAB","d":"qBeHA8uRPLeolVdxYyPUlob13jUog3ySaXSLEiC30lYTmnOvkkpR3HTfkCMyupSbpJIvUgNGdJgaNXPp_8i46ZW4W6Yax4mUbFEndzRJjaBstCzPU7a-PlvTcKMq9wOl_Mng3kq6UZycRd1hkI7k8Ko_bEGYW1TUbkbbwNMhPak","p":"5pi3e8CeCu3-Khe04_PmbhaEncXRSVAM3veASrlaOeRQo86XiGhQwqa_3-j0H5JXbBJulQcYjzZLeIK2bwou6w","q":"wsYI39CtPgMXS7MBCoWIeJNWcDROXJx1fYbzILeOzG0KyXcBqvaPw6vsutQPoyOv0XRltPCldVJA3pln7ADxlw","dp":"cDtZ6kBYa2dj8eax4tR9jY0mJIf4EZ-FdCuv5C6MTGrkGKXfOMPUsrhn4LnHv2oBZJcf_SaD_IfneZLc6fRh2w","dq":"lA3nBwLf_ahp1-AM5YuVrloJNad8_YbtBGtFetQtFxW4QmZU_TkJFSsl-uphrJfe-O9qtHzMuP66Urr3tP0Opw","qi":"qp70XBuerbZ1el4T4LvdZ8af5A-WaXlR4zjl3EdQ-s6CJ6etaTZ8MEtCZz0xNkmXDdy75VaennpYIXYkFmCWiw"}]}`,
	},

	// ECDSA Private P-256, in pkcs8
	{
		pem: []byte(`-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgvw58OTuD3Y9sxa6B
s7zoo+14+J0IiA20ioMpG1YW8n6hRANCAASxBD0AhgxsNp9Y6MJmdCCFFD9mhjuD
lPkkQutDcL3YWwYv3VjnxBfEDJ8XK0AlONbSlPXSvEW2rUsDUxn5QqUO
-----END PRIVATE KEY-----
`),
		jwks: `{"keys":[{"kty":"EC","crv":"P-256","x":"sQQ9AIYMbDafWOjCZnQghRQ_ZoY7g5T5JELrQ3C92Fs","y":"Bi_dWOfEF8QMnxcrQCU41tKU9dK8RbatSwNTGflCpQ4","d":"vw58OTuD3Y9sxa6Bs7zoo-14-J0IiA20ioMpG1YW8n4"}]}`,
	},

	// Ed25519 Private (RFC 8037 A.1)
	{
		pem: []byte(`-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g
-----END PRIVATE KEY-----
`),
		jwks: `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}]}`,
	},

	// X25519 Private (RFC 7748 6.1 Alice)
	{
		pem: []byte(`-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq
-----END PRIVATE KEY-----
`),
		jwks: `{"keys":[{"kty":"OKP","crv":"X25519","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo","d":"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo"}]}`,
	},

	// ML-DSA-44 Private, seed-only (RFC 9964 A.1)
	{
		pem: []byte(`-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAA
-----END PRIVATE KEY-----
`),
		jwks: `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ","priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`,
	},

	// Multiple
	{
		pem: []byte(`-----BEGIN PRIVATE KEY-----
MIICeAIBADANBgkqhkiG9w0BAQEFAASCAmIwggJeAgEAAoGBAK9yHSgSapN62QkL
BwPUSuW/+aDSFCS259j0HxxiP9OysKuX5VgMWJT0gsfWU91bwGb+mu4QMjJOKTOA
kIHCmh0BTe1Bo5lF1841EkPSNxDsl8nbANpata1NKc3qxl3cLEpDA/2gLqmxFTn0
mmI6fEuFHt+1e5+TLFhtjvG5LOedAgMBAAECgYEAqBeHA8uRPLeolVdxYyPUlob1
3jUog3ySaXSLEiC30lYTmnOvkkpR3HTfkCMyupSbpJIvUgNGdJgaNXPp/8i46ZW4
W6Yax4mUbFEndzRJjaBstCzPU7a+PlvTcKMq9wOl/Mng3kq6UZycRd1hkI7k8Ko/
bEGYW1TUbkbbwNMhPakCQQDmmLd7wJ4K7f4qF7Tj8+ZuFoSdxdFJUAze94BKuVo5
5FCjzpeIaFDCpr/f6PQfkldsEm6VBxiPNkt4grZvCi7rAkEAwsYI39CtPgMXS7MB
CoWIeJNWcDROXJx1fYbzILeOzG0KyXcBqvaPw6vsutQPoyOv0XRltPCldVJA3pln
7ADxlwJAcDtZ6kBYa2dj8eax4tR9jY0mJIf4EZ+FdCuv5C6MTGrkGKXfOMPUsrhn
4LnHv2oBZJcf/SaD/IfneZLc6fRh2wJBAJQN5wcC3/2oadfgDOWLla5aCTWnfP2G
7QRrRXrULRcVuEJmVP05CRUrJfrqYayX3vjvarR8zLj+ulK697T9DqcCQQCqnvRc
G56ttnV6XhPgu91nxp/kD5ZpeVHjOOXcR1D6zoInp61pNnwwS0JnPTE2SZcN3Lvl
Vp6eelghdiQWYJaL
-----END PRIVATE KEY-----
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgvw58OTuD3Y9sxa6B
s7zoo+14+J0IiA20ioMpG1YW8n6hRANCAASxBD0AhgxsNp9Y6MJmdCCFFD9mhjuD
lPkkQutDcL3YWwYv3VjnxBfEDJ8XK0AlONbSlPXSvEW2rUsDUxn5QqUO
-----END PRIVATE KEY-----
`),
		jwks: `{"keys":[{"kty":"RSA","alg":"RS128","n":"r3IdKBJqk3rZCQsHA9RK5b_5oNIUJLbn2PQfHGI_07Kwq5flWAxYlPSCx9ZT3VvAZv6a7hAyMk4pM4CQgcKaHQFN7UGjmUXXzjUSQ9I3EOyXydsA2lq1rU0pzerGXdwsSkMD_aAuqbEVOfSaYjp8S4Ue37V7n5MsWG2O8bks550","e":"AQAB","d":"qBeHA8uRPLeolVdxYyPUlob13jUog3ySaXSLEiC30lYTmnOvkkpR3HTfkCMyupSbpJIvUgNGdJgaNXPp_8i46ZW4W6Yax4mUbFEndzRJjaBstCzPU7a-PlvTcKMq9wOl_Mng3kq6UZycRd1hkI7k8Ko_bEGYW1TUbkbbwNMhPak","p":"5pi3e8CeCu3-Khe04_PmbhaEncXRSVAM3veASrlaOeRQo86XiGhQwqa_3-j0H5JXbBJulQcYjzZLeIK2bwou6w","q":"wsYI39CtPgMXS7MBCoWIeJNWcDROXJx1fYbzILeOzG0KyXcBqvaPw6vsutQPoyOv0XRltPCldVJA3pln7ADxlw","dp":"cDtZ6kBYa2dj8eax4tR9jY0mJIf4EZ-FdCuv5C6MTGrkGKXfOMPUsrhn4LnHv2oBZJcf_SaD_IfneZLc6fRh2w","dq":"lA3nBwLf_ahp1-AM5YuVrloJNad8_YbtBGtFetQtFxW4QmZU_TkJFSsl-uphrJfe-O9qtHzMuP66Urr3tP0Opw","qi":"qp70XBuerbZ1el4T4LvdZ8af5A-WaXlR4zjl3EdQ-s6CJ6etaTZ8MEtCZz0xNkmXDdy75VaennpYIXYkFmCWiw"},{"kty":"EC","crv":"P-256","x":"sQQ9AIYMbDafWOjCZnQghRQ_ZoY7g5T5JELrQ3C92Fs","y":"Bi_dWOfEF8QMnxcrQCU41tKU9dK8RbatSwNTGflCpQ4","d":"vw58OTuD3Y9sxa6Bs7zoo-14-J0IiA20ioMpG1YW8n4"}]}`,
	},
}

func TestMixedPEMs(t *testing.T) {
	for _, cse := range mixeds {
		rendered, err := PEM2JWKS(cse.pem)
		require.NoError(t, err)

		require.Equal(t, cse.jwks, rendered, "JWKS for crypto object doesn't match expected object")
	}
}
func TestPublicPEMsIdentity(t *testing.T) {
	for _, cse := range publics {
		rendered, err := PEM2JWKS(cse.pem)
		require.NoError(t, err)

		require.Equal(t, cse.jwks, rendered, "JWKS for crypto object doesn't match expected object")

		back, err := JWKS2PEM([]byte(rendered))
		require.NoError(t, err)

		require.Equal(t, cse.pem, back, "PEM->JWKS->PEM is not identity")
	}
}
func TestMixedKeys(t *testing.T) {
	for _, cse := range mixeds {
		ders, err := parsePEM(cse.pem)
		require.NoError(t, err)
		var keys []any
		for _, der := range ders {
			key, err := parseDER(der)
			require.NoError(t, err)
			keys = append(keys, key)
		}

		rendered, err := Keys2JWKS(keys)
		require.NoError(t, err)

		require.Equal(t, cse.jwks, rendered, "JWKS for crypto object doesn't match expected object")
	}
}

func TestPrivatePEMs(t *testing.T) {
	for _, cse := range privates {
		rendered, err := PEM2JWKS(cse.pem)
		require.NoError(t, err)

		require.Equal(t, cse.jwks, string(rendered), "JWKS for crypto object doesn't match expected object")
	}
}
func TestPrivatePEMsIdentity(t *testing.T) {
	for _, cse := range privates {
		rendered, err := PEM2JWKS(cse.pem)
		require.NoError(t, err)

		require.Equal(t, cse.jwks, rendered, "JWKS for crypto object doesn't match expected object")
		t.Log(rendered)

		back, err := JWKS2PEM([]byte(rendered))
		require.NoError(t, err)

		require.Equal(t, cse.pem, back, "PEM->JWKS->PEM is not identity")
	}
}
func TestPrivateKeys(t *testing.T) {
	for _, cse := range privates {
		ders, err := parsePEM(cse.pem)
		require.NoError(t, err)
		var keys []any
		for _, der := range ders {
			key, err := parseDER(der)
			require.NoError(t, err)
			keys = append(keys, key)
		}

		rendered, err := Keys2JWKS(keys)
		require.NoError(t, err)

		require.Equal(t, cse.jwks, string(rendered), "JWKS for crypto object doesn't match expected object")
	}
}
