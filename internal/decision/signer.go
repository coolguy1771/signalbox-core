// Package decision signs what core allowed. Workers verify it with
// signalbox-sdk/decision and cannot sign.
package decision

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/go-jose/go-jose/v4"

	"github.com/coolguy1771/signalbox/api/worker"

	verify "github.com/coolguy1771/signalbox-sdk/decision"
)

// Signer signs decision claims with one ECDSA P-256 key.
type Signer struct {
	signer jose.Signer
	public jose.JSONWebKey
}

// LoadSigner reads a PKCS #8 private key in PEM form.
func LoadSigner(path string) (*Signer, error) {
	b, err := os.ReadFile(path) //nolint:gosec // The operator sets this path.
	if err != nil {
		return nil, fmt.Errorf("read decision key: %w", err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("decision key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("decision key is not PKCS #8")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("decision key is not ECDSA")
	}
	return NewSigner(key)
}

// NewSigner returns a signer. The key ID is the key's RFC 7638 thumbprint.
func NewSigner(key *ecdsa.PrivateKey) (*Signer, error) {
	if key.Curve != elliptic.P256() {
		return nil, errors.New("decision key must use P-256")
	}
	public := jose.JSONWebKey{Key: key.Public(), Algorithm: string(verify.Algorithm), Use: "sig"}
	sum, err := public.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	public.KeyID = base64.RawURLEncoding.EncodeToString(sum)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: verify.Algorithm, Key: jose.JSONWebKey{Key: key, KeyID: public.KeyID}}, nil)
	if err != nil {
		return nil, err
	}
	return &Signer{signer: signer, public: public}, nil
}

// Sign returns a compact JWS.
func (s *Signer) Sign(c worker.DecisionClaims) (string, error) {
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sig, err := s.signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("sign decision: %w", err)
	}
	return sig.CompactSerialize()
}

// KeySet returns the public key as a JWK set.
func (s *Signer) KeySet() ([]byte, error) {
	return json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{s.public}})
}
