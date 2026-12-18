// Package oidc is a small OpenID Connect relying party: discovery, the
// authorization code flow with PKCE, ID token verification against the
// provider's JWKS, and an optional userinfo lookup. It uses only the
// standard library, so CoreScope gains no third-party dependency.
//
// Supported signature algorithms: RS256, RS384, RS512, PS256, PS384, PS512,
// ES256, ES384 and ES512. "none" and the HMAC algorithms are refused.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config describes one provider and this client's registration there.
type Config struct {
	Issuer       string   // e.g. https://id.example.org (no trailing slash needed)
	ClientID     string   // required
	ClientSecret string   // empty for a public (PKCE-only) client
	RedirectURL  string   // absolute callback URL registered at the provider
	Scopes       []string // "openid" is added when missing
	// HTTPClient is used for discovery, JWKS, token and userinfo requests.
	// Nil means a client with a 10 s timeout.
	HTTPClient *http.Client
	// Now is the clock; nil means time.Now. Tests set it.
	Now func() time.Time
}

// Metadata is the subset of the discovery document the flow needs.
type Metadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	EndSessionEndpoint    string   `json:"end_session_endpoint"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
}

// Provider is a discovered provider. It is safe for concurrent use.
type Provider struct {
	cfg  Config
	meta Metadata
	keys *keySet
}

// ErrVerify wraps every ID token rejection.
var ErrVerify = errors.New("oidc: id token rejected")

const (
	maxBody   = 1 << 20 // discovery, JWKS, token and userinfo answers
	clockSkew = 2 * time.Minute
)

// Discover fetches <issuer>/.well-known/openid-configuration and checks that
// the document names the same issuer.
func Discover(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.ClientID == "" {
		return nil, errors.New("oidc: client id is required")
	}
	iss := strings.TrimRight(cfg.Issuer, "/")
	u, err := url.Parse(iss)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !isLoopback(u.Hostname())) {
		return nil, errors.New("oidc: issuer must be an https URL")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	var m Metadata
	if err := getJSON(ctx, cfg.HTTPClient, iss+"/.well-known/openid-configuration", "", &m); err != nil {
		return nil, fmt.Errorf("oidc: discovery: %w", err)
	}
	if strings.TrimRight(m.Issuer, "/") != iss {
		return nil, fmt.Errorf("oidc: discovery names issuer %q, expected %q", m.Issuer, iss)
	}
	if m.AuthorizationEndpoint == "" || m.TokenEndpoint == "" || m.JWKSURI == "" {
		return nil, errors.New("oidc: discovery document lacks an authorization, token or jwks endpoint")
	}
	cfg.Issuer = m.Issuer
	p := &Provider{cfg: cfg, meta: m}
	p.keys = &keySet{uri: m.JWKSURI, client: cfg.HTTPClient, now: cfg.Now}
	return p, nil
}

// NewFlow returns fresh random state, nonce and PKCE verifier values for one
// login attempt.
func NewFlow() (state, nonce, verifier string, err error) {
	vals := make([]string, 3)
	for i := range vals {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", "", "", err
		}
		vals[i] = base64.RawURLEncoding.EncodeToString(b)
	}
	return vals[0], vals[1], vals[2], nil
}

// AuthURL is the provider URL to send the browser to.
func (p *Provider) AuthURL(state, nonce, verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {p.cfg.RedirectURL},
		"scope":                 {strings.Join(p.scopes(), " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(p.meta.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return p.meta.AuthorizationEndpoint + sep + q.Encode()
}

func (p *Provider) scopes() []string {
	out := []string{"openid"}
	for _, s := range p.cfg.Scopes {
		if s = strings.TrimSpace(s); s != "" && s != "openid" {
			out = append(out, s)
		}
	}
	return out
}

// Tokens is the token endpoint's answer.
type Tokens struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
}

// Exchange trades an authorization code for tokens.
func (p *Provider) Exchange(ctx context.Context, code, verifier string) (*Tokens, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.cfg.RedirectURL},
		"code_verifier": {verifier},
		"client_id":     {p.cfg.ClientID},
	}
	useBasic := p.cfg.ClientSecret != "" && p.basicAllowed()
	if p.cfg.ClientSecret != "" && !useBasic {
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if useBasic {
		// RFC 6749 §2.3.1: both parts are form-encoded before Basic.
		req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	}
	res, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: token request: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return nil, fmt.Errorf("oidc: token response: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
			Desc  string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &e)
		if e.Error != "" {
			return nil, fmt.Errorf("oidc: token endpoint: %s %s", e.Error, e.Desc)
		}
		return nil, fmt.Errorf("oidc: token endpoint answered HTTP %d", res.StatusCode)
	}
	var t Tokens
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, fmt.Errorf("oidc: token response: %w", err)
	}
	if t.IDToken == "" {
		return nil, errors.New("oidc: token response has no id_token")
	}
	return &t, nil
}

// basicAllowed: client_secret_basic is the default (RFC 8414); post only
// when the provider lists post and not basic.
func (p *Provider) basicAllowed() bool {
	m := p.meta.TokenAuthMethods
	if len(m) == 0 {
		return true
	}
	post := false
	for _, v := range m {
		if v == "client_secret_basic" {
			return true
		}
		if v == "client_secret_post" {
			post = true
		}
	}
	return !post
}

// Claims are the verified claims of one login. Raw holds every claim of the
// ID token, undecoded, with userinfo claims added where the ID token lacks
// them; Values reads the free-form ones (roles, groups).
type Claims struct {
	Subject           string
	Email             string
	EmailVerified     bool
	Name              string
	PreferredUsername string
	Raw               map[string]json.RawMessage
}

// idTokenClaims are the registered claims Verify checks.
type idTokenClaims struct {
	Iss   string   `json:"iss"`
	Sub   string   `json:"sub"`
	Aud   audience `json:"aud"`
	Azp   string   `json:"azp"`
	Exp   *float64 `json:"exp"`
	Iat   *float64 `json:"iat"`
	Nbf   *float64 `json:"nbf"`
	Nonce string   `json:"nonce"`
}

// audience is "aud": one string or an array of strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("aud is neither a string nor an array of strings")
	}
	*a = many
	return nil
}

// profileClaims are the standard claims copied into Claims.
type profileClaims struct {
	Sub               string   `json:"sub"`
	Email             string   `json:"email"`
	EmailVerified     flexBool `json:"email_verified"`
	Name              string   `json:"name"`
	PreferredUsername string   `json:"preferred_username"`
}

// flexBool accepts true/false and, as some providers send, "true"/"false".
type flexBool bool

func (f *flexBool) UnmarshalJSON(b []byte) error {
	var v bool
	if err := json.Unmarshal(b, &v); err == nil {
		*f = flexBool(v)
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		*f = false
		return nil
	}
	*f = flexBool(s == "true")
	return nil
}

// Verify checks a raw ID token's signature, issuer, audience, expiry and
// nonce and returns its claims.
func (p *Provider) Verify(ctx context.Context, rawIDToken, nonce string) (*Claims, error) {
	parts := strings.Split(rawIDToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed token", ErrVerify)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrVerify, err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature encoding", ErrVerify)
	}
	if err := p.keys.verify(ctx, hdr.Alg, hdr.Kid, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVerify, err)
	}
	raw := map[string]json.RawMessage{}
	if err := decodeSegment(parts[1], &raw); err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrVerify, err)
	}
	var reg idTokenClaims
	if err := decodeSegment(parts[1], &reg); err != nil {
		return nil, fmt.Errorf("%w: claims: %v", ErrVerify, err)
	}
	if err := p.checkClaims(reg, nonce); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVerify, err)
	}
	return claimsFrom(raw)
}

func (p *Provider) checkClaims(c idTokenClaims, nonce string) error {
	if c.Iss != p.cfg.Issuer {
		return fmt.Errorf("issuer %q", c.Iss)
	}
	found := false
	for _, a := range c.Aud {
		if a == p.cfg.ClientID {
			found = true
		}
	}
	if !found {
		return errors.New("audience does not include this client")
	}
	if c.Azp != "" && c.Azp != p.cfg.ClientID {
		return errors.New("authorized party is another client")
	}
	if len(c.Aud) > 1 && c.Azp != p.cfg.ClientID {
		return errors.New("several audiences and no matching azp")
	}
	now := p.cfg.Now()
	if c.Exp == nil || now.After(unixTime(*c.Exp).Add(clockSkew)) {
		return errors.New("token expired")
	}
	if c.Iat != nil && unixTime(*c.Iat).After(now.Add(clockSkew)) {
		return errors.New("token issued in the future")
	}
	if c.Nbf != nil && unixTime(*c.Nbf).After(now.Add(clockSkew)) {
		return errors.New("token not yet valid")
	}
	if nonce == "" || c.Nonce != nonce {
		return errors.New("nonce mismatch")
	}
	if c.Sub == "" {
		return errors.New("no subject")
	}
	return nil
}

func unixTime(v float64) time.Time { return time.Unix(int64(v), 0) }

// Userinfo fetches the userinfo endpoint and adds the claims the ID token
// lacks to c. A provider without the endpoint leaves c unchanged. The
// answer must name the same subject.
func (p *Provider) Userinfo(ctx context.Context, accessToken string, c *Claims) error {
	if p.meta.UserinfoEndpoint == "" || accessToken == "" {
		return nil
	}
	info := map[string]json.RawMessage{}
	if err := getJSON(ctx, p.cfg.HTTPClient, p.meta.UserinfoEndpoint, accessToken, &info); err != nil {
		return fmt.Errorf("oidc: userinfo: %w", err)
	}
	var sub string
	if err := json.Unmarshal(info["sub"], &sub); err != nil || sub != c.Subject {
		return errors.New("oidc: userinfo names another subject")
	}
	merged := make(map[string]json.RawMessage, len(c.Raw)+len(info))
	for k, v := range info {
		merged[k] = v
	}
	for k, v := range c.Raw { // the signed ID token wins
		merged[k] = v
	}
	nc, err := claimsFrom(merged)
	if err != nil {
		return fmt.Errorf("oidc: userinfo: %w", err)
	}
	*c = *nc
	return nil
}

func claimsFrom(raw map[string]json.RawMessage) (*Claims, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var pc profileClaims
	if err := json.Unmarshal(b, &pc); err != nil {
		return nil, fmt.Errorf("%w: profile claims: %v", ErrVerify, err)
	}
	return &Claims{Subject: pc.Sub, Email: pc.Email, EmailVerified: bool(pc.EmailVerified),
		Name: pc.Name, PreferredUsername: pc.PreferredUsername, Raw: raw}, nil
}

// Values returns the strings a claim holds, for role checks: the items of
// an array, the keys of an object (Zitadel's role claims are objects keyed
// by role), or the words of a space-separated string. Name may be a dotted
// path ("realm_access.roles"); a claim whose own name contains dots (a URN)
// is matched whole first.
func (c *Claims) Values(name string) []string {
	v, ok := c.Raw[name]
	if !ok {
		level := c.Raw
		parts := strings.Split(name, ".")
		for i, part := range parts {
			if v, ok = level[part]; !ok {
				return nil
			}
			if i < len(parts)-1 {
				level = nil
				if json.Unmarshal(v, &level) != nil {
					return nil
				}
			}
		}
	}
	var list []json.RawMessage
	if json.Unmarshal(v, &list) == nil {
		out := make([]string, 0, len(list))
		for _, item := range list {
			var s string
			if json.Unmarshal(item, &s) == nil {
				out = append(out, s)
			}
		}
		return out
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(v, &obj) == nil {
		out := make([]string, 0, len(obj))
		for k := range obj {
			out = append(out, k)
		}
		return out
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		return strings.Fields(s)
	}
	return nil
}

// HasValue reports whether the claim holds want.
func (c *Claims) HasValue(name, want string) bool {
	for _, v := range c.Values(name) {
		if v == want {
			return true
		}
	}
	return false
}

// ---- helpers ----

func getJSON(ctx context.Context, client *http.Client, u, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", res.StatusCode, u)
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxBody)).Decode(out)
}

func decodeSegment(seg string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// keySet caches the provider's JWKS and refetches it, at most once a
// minute, when a token names a key it does not hold (key rotation).
type keySet struct {
	uri    string
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	keys    map[string]jwk // by kid; "" holds a lone key without kid
	fetched time.Time
}
