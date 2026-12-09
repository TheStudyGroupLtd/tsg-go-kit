package authkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type testClaims struct {
	ID string `json:"customer_id"`
	jwt.RegisteredClaims
}

func setup(t *testing.T) (*Verifier, func(kid, iss string, priv ed25519.PrivateKey) string, map[string]ed25519.PrivateKey) {
	t.Helper()
	privs := map[string]ed25519.PrivateKey{}
	var jwks []map[string]string
	for _, kid := range []string{"staff-aaa", "customer-bbb"} {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		privs[kid] = priv
		jwks = append(jwks, map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": base64.RawURLEncoding.EncodeToString(pub)})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": jwks})
	}))
	t.Cleanup(srv.Close)

	sign := func(kid, iss string, priv ed25519.PrivateKey) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, testClaims{ID: "c1", RegisteredClaims: jwt.RegisteredClaims{
			Issuer: iss, ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		}})
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return NewVerifier(srv.URL), sign, privs
}

func TestVerifier(t *testing.T) {
	v, sign, privs := setup(t)

	cust := sign("customer-bbb", IssuerCustomer, privs["customer-bbb"])
	if err := v.Parse(cust, KindCustomer, &testClaims{}); err != nil {
		t.Fatalf("valid customer token refused: %v", err)
	}
	if err := v.Parse(cust, KindStaff, &testClaims{}); err == nil {
		t.Fatal("customer token passed as staff")
	}

	// Signed by the customer key but labelled as the staff key
	forged := sign("staff-aaa", IssuerStaff, privs["customer-bbb"])
	if err := v.Parse(forged, KindStaff, &testClaims{}); err == nil {
		t.Fatal("token with wrong key accepted")
	}

	// The old shared-secret tokens
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, testClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: IssuerCustomer, ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}})
	hs.Header["kid"] = "customer-bbb"
	old, _ := hs.SignedString([]byte("secret"))
	if err := v.Parse(old, KindCustomer, &testClaims{}); err == nil {
		t.Fatal("HS256 token accepted")
	}

	wrongIss := sign("customer-bbb", IssuerStaff, privs["customer-bbb"])
	if err := v.Parse(wrongIss, KindCustomer, &testClaims{}); err == nil {
		t.Fatal("wrong issuer accepted")
	}
}
