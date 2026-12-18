package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/meshcore-analyzer/users"
)

// testIdP is a one-key OpenID provider: the token endpoint answers "good"
// with an ID token carrying claims (nonce filled in from the last login).
type testIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &testIdP{key: k}
	m := http.NewServeMux()
	m.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize",
			"token_endpoint": p.srv.URL + "/token", "jwks_uri": p.srv.URL + "/jwks",
		})
	})
	m.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		b := base64.RawURLEncoding.EncodeToString
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k", "n": b(k.N.Bytes()), "e": b(big.NewInt(int64(k.E)).Bytes()),
		}}})
	})
	m.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("code") != "good" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": p.sign(), "access_token": "at"})
	})
	p.srv = httptest.NewServer(m)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *testIdP) sign() string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	signed := enc(map[string]string{"alg": "RS256", "kid": "k"}) + "." + enc(p.claims)
	sum := sha256.Sum256([]byte(signed))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (p *testIdP) baseClaims(email string, roles ...string) map[string]any {
	rs := map[string]any{}
	for _, r := range roles {
		rs[r] = map[string]any{"1": "org"}
	}
	now := time.Now().Unix()
	return map[string]any{
		"iss": p.srv.URL, "aud": "corescope", "sub": "sub-" + email, "exp": now + 300, "iat": now,
		"email": email, "email_verified": true, "name": "Test Member",
		"urn:zitadel:iam:org:project:roles": rs,
	}
}

// newOIDCFixture is newAuthFixture with userManagement.oidc on.
func newOIDCFixture(t *testing.T, mod func(*OIDCConfig), adminEmails ...string) (*authFixture, *testIdP) {
	t.Helper()
	idp := newTestIdP(t)
	f := newAuthFixture(t, adminEmails...)
	cfg := &OIDCConfig{Enabled: true, Issuer: idp.srv.URL, ClientID: "corescope", ClientSecret: "s",
		RoleClaim: "urn:zitadel:iam:org:project:roles", RequiredRole: "member", AdminRole: "corescope-admin"}
	if mod != nil {
		mod(cfg)
	}
	set, err := resolveOIDC(cfg, f.srv.auth.set.baseURL, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	f.srv.auth.set.oidc = set
	f.srv.auth.oidc = newOIDCLogin(set)
	f.router = mux.NewRouter()
	f.srv.registerAuthRoutes(f.router)
	return f, idp
}

// runOIDCLogin runs login + callback for claims and returns the callback
// answer and the session cookie it set, if any.
func runOIDCLogin(t *testing.T, f *authFixture, idp *testIdP, claims map[string]any, ret string) (*httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()
	w := f.do("GET", "/api/auth/oidc/login?return="+url.QueryEscape(ret), nil)
	if w.Code != http.StatusFound {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	if !strings.HasPrefix(loc.String(), idp.srv.URL+"/authorize?") {
		t.Fatalf("login redirect %s", loc)
	}
	var stateCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == oidcStateCookie {
			stateCookie = c
		}
	}
	if stateCookie == nil || !stateCookie.HttpOnly || !stateCookie.Secure {
		t.Fatalf("state cookie %+v", stateCookie)
	}
	claims["nonce"] = loc.Query().Get("nonce")
	idp.claims = claims
	cb := f.do("GET", "/api/auth/oidc/callback?code=good&state="+url.QueryEscape(loc.Query().Get("state")), nil,
		func(r *http.Request) { r.AddCookie(stateCookie) })
	for _, c := range cb.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			return cb, c
		}
	}
	return cb, nil
}

func ssoCode(w *httptest.ResponseRecorder) string {
	loc := w.Header().Get("Location")
	_, after, ok := strings.Cut(loc, "?sso=")
	if !ok {
		return ""
	}
	return after
}

func TestOIDCCreatesAccountAndSession(t *testing.T) {
	f, idp := newOIDCFixture(t, nil)
	w, sess := runOIDCLogin(t, f, idp, idp.baseClaims("New@Example.org", "member"), "#/live")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != testBase+"/#/live" || sess == nil {
		t.Fatalf("callback: %d %s (session %v)", w.Code, w.Header().Get("Location"), sess)
	}
	u, err := f.st.GetByEmail("new@example.org")
	if err != nil || u.Status != users.StatusActive || u.Role != users.RoleUser || u.DisplayName != "Test Member" {
		t.Fatalf("account %+v %v", u, err)
	}
	me := f.do("GET", "/api/auth/me", nil, func(r *http.Request) { r.AddCookie(sess) })
	if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), "new@example.org") {
		t.Fatalf("me: %d %s", me.Code, me.Body)
	}
	// The random password is unusable.
	if ok, _ := users.VerifyPassword(u.PasswordHash, ""); ok {
		t.Fatal("empty password works")
	}
}

func TestOIDCRoles(t *testing.T) {
	f, idp := newOIDCFixture(t, nil)
	if w, _ := runOIDCLogin(t, f, idp, idp.baseClaims("out@example.org"), ""); ssoCode(w) != "not_allowed" {
		t.Fatalf("no member role: %s", w.Header().Get("Location"))
	}
	if _, err := f.st.GetByEmail("out@example.org"); err == nil {
		t.Fatal("account created without the required role")
	}
	runOIDCLogin(t, f, idp, idp.baseClaims("a@example.org", "member", "corescope-admin"), "")
	runOIDCLogin(t, f, idp, idp.baseClaims("b@example.org", "member", "corescope-admin"), "")
	if u, _ := f.st.GetByEmail("a@example.org"); u.Role != users.RoleAdmin {
		t.Fatal("admin role not applied")
	}
	// Withdrawn at the provider: demoted, since another admin remains.
	runOIDCLogin(t, f, idp, idp.baseClaims("a@example.org", "member"), "")
	if u, _ := f.st.GetByEmail("a@example.org"); u.Role != users.RoleUser {
		t.Fatal("admin role not withdrawn")
	}
	// The last admin is never demoted.
	runOIDCLogin(t, f, idp, idp.baseClaims("b@example.org", "member"), "")
	if u, _ := f.st.GetByEmail("b@example.org"); u.Role != users.RoleAdmin {
		t.Fatal("last admin demoted")
	}
}

func TestOIDCExistingAccounts(t *testing.T) {
	f, idp := newOIDCFixture(t, nil)
	hash, _ := users.HashPassword("squatter-password")
	p, _ := f.st.CreatePending("pending@example.org", "Pending", hash)
	if _, sess := runOIDCLogin(t, f, idp, idp.baseClaims("pending@example.org", "member"), ""); sess == nil {
		t.Fatal("pending account not activated")
	}
	u, _ := f.st.GetByID(p.ID)
	if u.Status != users.StatusActive {
		t.Fatal("not active")
	}
	if ok, _ := users.VerifyPassword(u.PasswordHash, "squatter-password"); ok {
		t.Fatal("pending password kept")
	}
	d, _ := f.st.CreatePending("off@example.org", "Off", hash)
	_ = f.st.Activate(d.ID, users.RoleUser, nil)
	_ = f.st.SetStatus(d.ID, users.StatusDisabled)
	if w, sess := runOIDCLogin(t, f, idp, idp.baseClaims("off@example.org", "member"), ""); sess != nil || ssoCode(w) != "disabled" {
		t.Fatal("disabled account logged in")
	}
}

func TestOIDCRefusals(t *testing.T) {
	f, idp := newOIDCFixture(t, func(c *OIDCConfig) { no := false; c.AutoCreate = &no })
	if w, _ := runOIDCLogin(t, f, idp, idp.baseClaims("x@example.org", "member"), ""); ssoCode(w) != "no_account" {
		t.Fatalf("autoCreate off: %s", w.Header().Get("Location"))
	}
	c := idp.baseClaims("y@example.org", "member")
	c["email_verified"] = false
	if w, _ := runOIDCLogin(t, f, idp, c, ""); ssoCode(w) != "email_unverified" {
		t.Fatalf("unverified: %s", w.Header().Get("Location"))
	}
	// A callback without the browser's state cookie (login CSRF) fails.
	w := f.do("GET", "/api/auth/oidc/login", nil)
	loc, _ := url.Parse(w.Header().Get("Location"))
	cb := f.do("GET", "/api/auth/oidc/callback?code=good&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	if ssoCode(cb) != "expired" {
		t.Fatalf("no cookie: %s", cb.Header().Get("Location"))
	}
	// A callback without the cookie leaves the state alone, so the
	// browser that started the login can still finish it.
	st := loc.Query().Get("state")
	ck := &http.Cookie{Name: oidcStateCookie, Value: st}
	claims := idp.baseClaims("z@example.org", "member")
	claims["nonce"] = loc.Query().Get("nonce")
	idp.claims = claims
	withCookie := func(r *http.Request) { r.AddCookie(ck) }
	if cb = f.do("GET", "/api/auth/oidc/callback?code=good&state="+url.QueryEscape(st), nil, withCookie); ssoCode(cb) != "no_account" {
		t.Fatalf("own browser after a foreign callback: %s", cb.Header().Get("Location"))
	}
	// A state is single use: replaying the same callback fails.
	if cb = f.do("GET", "/api/auth/oidc/callback?code=good&state="+url.QueryEscape(st), nil, withCookie); ssoCode(cb) != "expired" {
		t.Fatalf("reused state: %s", cb.Header().Get("Location"))
	}
}

func TestOIDCReturnIsInApp(t *testing.T) {
	for in, want := range map[string]string{
		"#/live": "#/live", "": "#/account", "https://evil.example": "#/account",
		"//evil.example": "#/account", "#/x\r\nSet-Cookie: a": "#/account",
	} {
		if got := cleanReturn(in); got != want {
			t.Errorf("cleanReturn(%q) = %q", in, got)
		}
	}
}

func TestOIDCPasswordLoginOff(t *testing.T) {
	f, _ := newOIDCFixture(t, func(c *OIDCConfig) { no := false; c.PasswordLogin = &no }, "boss@example.org")
	w := f.do("POST", "/api/auth/login", map[string]string{"email": "someone@example.org", "password": "whatever-123"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("password login: %d", w.Code)
	}
	w = f.do("POST", "/api/auth/register", map[string]string{"email": "n@example.org", "displayName": "N", "password": "whatever-123"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("register: %d", w.Code)
	}
	// adminEmails keep password login (wrong password: 401, not 403).
	w = f.do("POST", "/api/auth/login", map[string]string{"email": "boss@example.org", "password": "whatever-123"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("config admin: %d", w.Code)
	}
}

func TestResolveOIDC(t *testing.T) {
	base, _ := url.Parse(testBase)
	env := func(k string) string {
		if k == "CORESCOPE_OIDC_CLIENT_SECRET" {
			return "from-env"
		}
		return ""
	}
	s, err := resolveOIDC(&OIDCConfig{Enabled: true, Issuer: "https://id.example.org/", ClientID: "c", ClientSecret: "cfg"}, base, env)
	if err != nil || s.clientSecret != "from-env" || s.issuer != "https://id.example.org" || s.label != defaultOIDCLabel ||
		s.redirectURL != testBase+"/api/auth/oidc/callback" || !s.autoCreate || s.noPasswordLogin || s.roleClaim != "roles" {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []*OIDCConfig{
		{Enabled: true, Issuer: "http://id.example.org", ClientID: "c"},
		{Enabled: true, Issuer: "https://id.example.org"},
		{Enabled: true, Issuer: "https://id.example.org", ClientID: "c", Label: strings.Repeat("x", 41)},
	} {
		if _, err := resolveOIDC(bad, base, env); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if s, _ := resolveOIDC(nil, base, env); s.enabled || s.noPasswordLogin {
		t.Fatal("absent block")
	}
}

// Settings built without resolveOIDC (most tests, and any future caller)
// must keep password login on: the zero value means "no oidc block".
func TestOIDCZeroSettingsKeepPasswordLogin(t *testing.T) {
	a := &authService{set: &userMgmtSettings{}}
	w := httptest.NewRecorder()
	if a.passwordLoginOff(w, "someone@example.org") || w.Code != http.StatusOK {
		t.Fatalf("zero settings refused password login: %d %s", w.Code, w.Body)
	}
}
