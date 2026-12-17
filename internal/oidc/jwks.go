package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"time"
)

type jwk struct {
	kid string
	pub crypto.PublicKey
}

type rawJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

const jwksMinRefresh = time.Minute

// verify checks sig over signed with the key kid names, refetching the
// JWKS once if the key is unknown.
func (k *keySet) verify(ctx context.Context, alg, kid string, signed, sig []byte) error {
	h, kind, err := algInfo(alg)
	if err != nil {
		return err
	}
	key, err := k.lookup(ctx, kid)
	if err != nil {
		return err
	}
	sum := digest(h, signed)
	switch kind {
	case "rsa", "pss":
		pub, ok := key.pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("key %q is not an RSA key", kid)
		}
		if kind == "pss" {
			err = rsa.VerifyPSS(pub, h, sum, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			err = rsa.VerifyPKCS1v15(pub, h, sum, sig)
		}
		if err != nil {
			return errors.New("bad signature")
		}
	case "ec":
		pub, ok := key.pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("key %q is not an EC key", kid)
		}
		size := (pub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return errors.New("bad signature length")
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(pub, sum, r, s) {
			return errors.New("bad signature")
		}
	}
	return nil
}

func algInfo(alg string) (crypto.Hash, string, error) {
	switch alg {
	case "RS256":
		return crypto.SHA256, "rsa", nil
	case "RS384":
		return crypto.SHA384, "rsa", nil
	case "RS512":
		return crypto.SHA512, "rsa", nil
	case "PS256":
		return crypto.SHA256, "pss", nil
	case "PS384":
		return crypto.SHA384, "pss", nil
	case "PS512":
		return crypto.SHA512, "pss", nil
	case "ES256":
		return crypto.SHA256, "ec", nil
	case "ES384":
		return crypto.SHA384, "ec", nil
	case "ES512":
		return crypto.SHA512, "ec", nil
	}
	return 0, "", fmt.Errorf("signature algorithm %q is not accepted", alg)
}

func digest(h crypto.Hash, b []byte) []byte {
	switch h {
	case crypto.SHA384:
		s := sha512.Sum384(b)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(b)
		return s[:]
	}
	s := sha256.Sum256(b)
	return s[:]
}

func (k *keySet) lookup(ctx context.Context, kid string) (jwk, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if key, ok := k.find(kid); ok {
		return key, nil
	}
	if !k.fetched.IsZero() && k.now().Sub(k.fetched) < jwksMinRefresh {
		return jwk{}, fmt.Errorf("unknown signing key %q", kid)
	}
	if err := k.fetch(ctx); err != nil {
		return jwk{}, err
	}
	if key, ok := k.find(kid); ok {
		return key, nil
	}
	return jwk{}, fmt.Errorf("unknown signing key %q", kid)
}

func (k *keySet) find(kid string) (jwk, bool) {
	if key, ok := k.keys[kid]; ok {
		return key, true
	}
	// A token without kid may use the set's only key.
	if kid == "" && len(k.keys) == 1 {
		for _, key := range k.keys {
			return key, true
		}
	}
	return jwk{}, false
}

func (k *keySet) fetch(ctx context.Context) error {
	var doc struct {
		Keys []rawJWK `json:"keys"`
	}
	k.fetched = k.now()
	if err := getJSON(ctx, k.client, k.uri, "", &doc); err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	keys := map[string]jwk{}
	for _, r := range doc.Keys {
		if r.Use != "" && r.Use != "sig" {
			continue
		}
		pub, err := r.publicKey()
		if err != nil {
			continue // skip keys of other types; one bad key must not hide the rest
		}
		keys[r.Kid] = jwk{kid: r.Kid, pub: pub}
	}
	if len(keys) == 0 {
		return errors.New("jwks: no usable signing keys")
	}
	k.keys = keys
	return nil
}

func (r rawJWK) publicKey() (crypto.PublicKey, error) {
	switch r.Kty {
	case "RSA":
		n, err1 := b64Int(r.N)
		e, err2 := b64Int(r.E)
		if err1 != nil || err2 != nil || !e.IsInt64() || e.Int64() < 3 || n.BitLen() < 2048 {
			return nil, errors.New("bad RSA key")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "EC":
		var c elliptic.Curve
		switch r.Crv {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		case "P-521":
			c = elliptic.P521()
		default:
			return nil, errors.New("unsupported curve")
		}
		x, err1 := b64Int(r.X)
		y, err2 := b64Int(r.Y)
		if err1 != nil || err2 != nil || !c.IsOnCurve(x, y) {
			return nil, errors.New("bad EC key")
		}
		return &ecdsa.PublicKey{Curve: c, X: x, Y: y}, nil
	}
	return nil, errors.New("unsupported key type")
}

func b64Int(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, errors.New("bad base64url integer")
	}
	return new(big.Int).SetBytes(b), nil
}
