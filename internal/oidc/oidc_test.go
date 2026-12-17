package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeIdP is a minimal OpenID provider for tests.
type fakeIdP struct {
	t        *testing.T
	srv      *httptest.Server
	rsaKey   *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
	kid      string
	jwksHits atomic.Int32
	// what the token endpoint returns next
	claims    map[string]any
	alg       string
	userinfo  map[string]any
	lastForm  url.Values
	lastBasic [2]string
	verifier  string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{t: t, rsaKey: rk, ecKey: ek, kid: "k1", alg: "RS256"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 f.srv.URL,
			"authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint":         f.srv.URL + "/token",
			"userinfo_endpoint":      f.srv.URL + "/userinfo",
			"jwks_uri":               f.srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		f.jwksHits.Add(1)
		b64 := base64.RawURLEncoding.EncodeToString
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
			{"kty": "RSA", "kid": f.kid, "use": "sig", "n": b64(f.rsaKey.N.Bytes()), "e": b64(big.NewInt(int64(f.rsaKey.E)).Bytes())},
			{"kty": "EC", "kid": "ec1", "crv": "P-256", "x": b64(pad(f.ecKey.X.Bytes(), 32)), "y": b64(pad(f.ecKey.Y.Bytes(), 32))},
			{"kty": "oct", "kid": "sym", "k": "c2VjcmV0"},
		}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.lastForm = r.PostForm
		u, p, _ := r.BasicAuth()
		f.lastBasic = [2]string{u, p}
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		_ = sum
		f.verifier = r.PostForm.Get("code_verifier")
		if r.PostForm.Get("code") != "good-code" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"bad code"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token": f.sign(f.claims), "access_token": "at-1", "token_type": "Bearer",
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(f.userinfo)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func pad(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	return append(make([]byte, n-len(b)), b...)
}

func (f *fakeIdP) sign(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	kid := f.kid
	if strings.HasPrefix(f.alg, "ES") {
		kid = "ec1"
	}
	signed := enc(map[string]any{"alg": f.alg, "kid": kid, "typ": "JWT"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signed))
	var sig []byte
	var err error
	switch f.alg {
	case "RS256":
		sig, err = rsa.SignPKCS1v15(rand.Reader, f.rsaKey, crypto.SHA256, sum[:])
	case "PS256":
		sig, err = rsa.SignPSS(rand.Reader, f.rsaKey, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES256":
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, f.ecKey, sum[:])
		sig = append(pad(r.Bytes(), 32), pad(s.Bytes(), 32)...)
	case "none":
		sig = nil
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeIdP) baseClaims(nonce string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": f.srv.URL, "sub": "user-1", "aud": "client-1", "exp": now + 300, "iat": now,
		"nonce": nonce, "email": "Owen@Example.org", "email_verified": true, "name": "Owen",
		"urn:zitadel:iam:org:project:roles": map[string]any{"member": map[string]any{"1": "x"}, "corescope-admin": map[string]any{"1": "x"}},
	}
}

func discover(t *testing.T, f *fakeIdP, secret string) *Provider {
	t.Helper()
	p, err := Discover(context.Background(), Config{
		Issuer: f.srv.URL + "/", ClientID: "client-1", ClientSecret: secret,
		RedirectURL: "https://cs.example.org/api/auth/oidc/callback", Scopes: []string{"email", "profile", "openid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFullFlowRS256(t *testing.T) {
	f := newFakeIdP(t)
	p := discover(t, f, "s3cr:et")
	state, nonce, verifier, err := NewFlow()
	if err != nil {
		t.Fatal(err)
	}
	au, _ := url.Parse(p.AuthURL(state, nonce, verifier))
	q := au.Query()
	if q.Get("scope") != "openid email profile" || q.Get("state") != state || q.Get("nonce") != nonce || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("auth url query: %v", q)
	}
	sum := sha256.Sum256([]byte(verifier))
	if q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatal("code challenge")
	}
	f.claims = f.baseClaims(nonce)
	tok, err := p.Exchange(context.Background(), "good-code", verifier)
	if err != nil {
		t.Fatal(err)
	}
	if f.verifier != verifier || f.lastBasic != [2]string{"client-1", "s3cr%3Aet"} || f.lastForm.Get("client_secret") != "" {
		t.Fatalf("token request: basic=%v form=%v", f.lastBasic, f.lastForm)
	}
	c, err := p.Verify(context.Background(), tok.IDToken, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user-1" || c.Email != "Owen@Example.org" || !c.EmailVerified || c.Name != "Owen" {
		t.Fatalf("claims %+v", c)
	}
	roles := c.Values("urn:zitadel:iam:org:project:roles")
	sort.Strings(roles)
	if strings.Join(roles, ",") != "corescope-admin,member" || !c.HasValue("urn:zitadel:iam:org:project:roles", "member") {
		t.Fatalf("roles %v", roles)
	}
	f.userinfo = map[string]any{"sub": "user-1", "preferred_username": "owen", "email": "other@example.org"}
	if err := p.Userinfo(context.Background(), tok.AccessToken, c); err != nil {
		t.Fatal(err)
	}
	if c.PreferredUsername != "owen" || c.Email != "Owen@Example.org" {
		t.Fatalf("userinfo merge %+v", c)
	}
	f.userinfo = map[string]any{"sub": "someone-else"}
	if err := p.Userinfo(context.Background(), tok.AccessToken, c); err == nil {
		t.Fatal("userinfo for another subject accepted")
	}
}

func TestAlgorithms(t *testing.T) {
	f := newFakeIdP(t)
	p := discover(t, f, "")
	for _, alg := range []string{"ES256", "PS256"} {
		f.alg = alg
		if _, err := p.Verify(context.Background(), f.sign(f.baseClaims("n")), "n"); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
	}
	f.alg = "none"
	if _, err := p.Verify(context.Background(), f.sign(f.baseClaims("n")), "n"); !errors.Is(err, ErrVerify) {
		t.Fatal("alg none accepted")
	}
	// HS256 with the oct key in the set must be refused before any key use.
	f.alg = "RS256"
	tok := f.sign(f.baseClaims("n"))
	parts := strings.Split(tok, ".")
	hs, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "sym"})
	forged := base64.RawURLEncoding.EncodeToString(hs) + "." + parts[1] + "." + parts[2]
	if _, err := p.Verify(context.Background(), forged, "n"); !errors.Is(err, ErrVerify) {
		t.Fatal("HS256 accepted")
	}
}

func TestPublicClientSendsNoSecret(t *testing.T) {
	f := newFakeIdP(t)
	p := discover(t, f, "")
	f.claims = f.baseClaims("n")
	if _, err := p.Exchange(context.Background(), "good-code", "v"); err != nil {
		t.Fatal(err)
	}
	if f.lastBasic[0] != "" || f.lastForm.Get("client_id") != "client-1" || f.lastForm.Get("client_secret") != "" {
		t.Fatalf("public client: basic=%v form=%v", f.lastBasic, f.lastForm)
	}
	if _, err := p.Exchange(context.Background(), "bad-code", "v"); err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("bad code: %v", err)
	}
}

func TestRejections(t *testing.T) {
	f := newFakeIdP(t)
	p := discover(t, f, "")
	cases := map[string]func(c map[string]any){
		"wrong issuer":   func(c map[string]any) { c["iss"] = "https://evil.example" },
		"wrong audience": func(c map[string]any) { c["aud"] = "other" },
		"multi aud no azp": func(c map[string]any) {
			c["aud"] = []any{"client-1", "other"}
		},
		"foreign azp":   func(c map[string]any) { c["azp"] = "other" },
		"expired":       func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"future iat":    func(c map[string]any) { c["iat"] = time.Now().Add(time.Hour).Unix() },
		"no sub":        func(c map[string]any) { delete(c, "sub") },
		"wrong nonce":   func(c map[string]any) { c["nonce"] = "x" },
		"missing nonce": func(c map[string]any) { delete(c, "nonce") },
	}
	for name, mut := range cases {
		c := f.baseClaims("n")
		mut(c)
		if _, err := p.Verify(context.Background(), f.sign(c), "n"); !errors.Is(err, ErrVerify) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// Multiple audiences with our azp are fine.
	c := f.baseClaims("n")
	c["aud"], c["azp"] = []any{"client-1", "other"}, "client-1"
	if _, err := p.Verify(context.Background(), f.sign(c), "n"); err != nil {
		t.Errorf("multi aud with azp: %v", err)
	}
	// Tampered payload.
	tok := f.sign(f.baseClaims("n"))
	parts := strings.Split(tok, ".")
	c = f.baseClaims("n")
	c["sub"] = "admin"
	b, _ := json.Marshal(c)
	if _, err := p.Verify(context.Background(), parts[0]+"."+base64.RawURLEncoding.EncodeToString(b)+"."+parts[2], "n"); !errors.Is(err, ErrVerify) {
		t.Error("tampered payload accepted")
	}
}

func TestKeyRotationRefetchIsBounded(t *testing.T) {
	f := newFakeIdP(t)
	p := discover(t, f, "")
	if _, err := p.Verify(context.Background(), f.sign(f.baseClaims("n")), "n"); err != nil {
		t.Fatal(err)
	}
	// Rotate: a new key under a new kid. The first token with it triggers
	// one refetch; within a minute an unknown kid does not refetch again.
	nk, _ := rsa.GenerateKey(rand.Reader, 2048)
	f.rsaKey, f.kid = nk, "k2"
	now := time.Now().Add(2 * time.Minute)
	p.keys.now = func() time.Time { return now }
	if _, err := p.Verify(context.Background(), f.sign(f.baseClaims("n")), "n"); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	hits := f.jwksHits.Load()
	f.kid = "k3"
	if _, err := p.Verify(context.Background(), f.sign(f.baseClaims("n")), "n"); err == nil {
		t.Fatal("unknown kid accepted")
	}
	if f.jwksHits.Load() != hits {
		t.Fatal("refetched within the minimum interval")
	}
}

func TestDiscoveryChecks(t *testing.T) {
	f := newFakeIdP(t)
	if _, err := Discover(context.Background(), Config{Issuer: "http://id.example.org", ClientID: "c"}); err == nil {
		t.Error("plain http issuer accepted")
	}
	if _, err := Discover(context.Background(), Config{Issuer: f.srv.URL + "/other", ClientID: "c"}); err == nil {
		t.Error("issuer mismatch accepted")
	}
	if _, err := Discover(context.Background(), Config{Issuer: f.srv.URL}); err == nil {
		t.Error("missing client id accepted")
	}
}

func TestValuesShapes(t *testing.T) {
	c := &Claims{Raw: map[string]any{
		"groups":       []any{"a", "b", 3},
		"scope":        "x y",
		"realm_access": map[string]any{"roles": []any{"admin"}},
	}}
	if !c.HasValue("groups", "b") || !c.HasValue("scope", "y") || !c.HasValue("realm_access.roles", "admin") || c.HasValue("missing", "x") {
		t.Fatal("claim shapes")
	}
}
