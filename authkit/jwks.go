// Package authkit checks login tokens issued by TSG-ERP.
//
// ERP signs tokens with Ed25519 keys and publishes only the public halves at
// /.well-known/jwks.json. This service fetches them from AUTH_JWKS_URL, so it
// can check a token but can never make one.
//
// Used by TSG-Prep (exam) and TSG-Learn (LMS).
package authkit

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Token kinds: a key's ID starts with the kind it signs.
const (
	KindStaff    = "staff"
	KindCustomer = "customer"

	IssuerStaff    = "tsg-erp"
	IssuerCustomer = "tsg-erp-customer"
)

const (
	maxKeyAge     = time.Hour        // refetch keys this often
	minRefetchGap = 30 * time.Second // at most one fetch this often, even for unknown key IDs
)

// Verifier checks ERP tokens against ERP's published keys.
type Verifier struct {
	url    string
	client *http.Client

	mu          sync.Mutex
	keys        map[string]ed25519.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
}

// NewVerifier fetches the keys in the background right away, so the first
// request does not wait for them.
func NewVerifier(jwksURL string) *Verifier {
	v := &Verifier{
		url:    jwksURL,
		client: &http.Client{Timeout: 5 * time.Second},
		keys:   map[string]ed25519.PublicKey{},
	}
	go func() {
		if _, err := v.key(""); err != nil && !errors.Is(err, errUnknownKey) {
			log.Printf("authkit: first key fetch from %s failed: %v", jwksURL, err)
		}
	}()
	return v
}

// Parse checks a token of the given kind and fills claims.
// It accepts only EdDSA tokens signed by an ERP key of that kind and issuer.
func (v *Verifier) Parse(tokenString, kind string, claims jwt.Claims) error {
	issuer := IssuerCustomer
	if kind == KindStaff {
		issuer = IssuerStaff
	}
	_, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if !strings.HasPrefix(kid, kind+"-") {
			return nil, fmt.Errorf("not a %s token", kind)
		}
		return v.key(kid)
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(issuer),
		jwt.WithExpirationRequired(),
	)
	return err
}

var errUnknownKey = errors.New("unknown key")

// key returns the public key with this ID, fetching the key set when it is
// stale or the ID is new (ERP may have rotated keys).
func (v *Verifier) key(kid string) (ed25519.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if k, ok := v.keys[kid]; ok && time.Since(v.fetchedAt) < maxKeyAge {
		return k, nil
	}
	if time.Since(v.lastAttempt) >= minRefetchGap {
		v.lastAttempt = time.Now()
		keys, err := v.fetch()
		if err != nil {
			log.Printf("authkit: fetching %s: %v", v.url, err)
		} else {
			v.keys, v.fetchedAt = keys, time.Now()
		}
	}
	// Serve a known key even if a refetch failed, so a short ERP outage does
	// not log everyone out
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return nil, errUnknownKey
}

func (v *Verifier) fetch() (map[string]ed25519.PublicKey, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	keys := make(map[string]ed25519.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(x)
	}
	if len(keys) == 0 {
		return nil, errors.New("no Ed25519 keys in set")
	}
	return keys, nil
}
