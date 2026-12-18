package main

// OpenID Connect login (userManagement.oidc). A second way into the same
// accounts: the provider proves the address, CoreScope finds or creates the
// account with that address and starts an ordinary web session. See
// docs/user-guide/accounts.md, "Sign in with an OpenID Connect provider".

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/meshcore-analyzer/oidc"
	"github.com/meshcore-analyzer/users"
)

// OIDCConfig is userManagement.oidc.
type OIDCConfig struct {
	Enabled      bool     `json:"enabled"`
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"clientId"`
	ClientSecret string   `json:"clientSecret,omitempty"` // or CORESCOPE_OIDC_CLIENT_SECRET
	Label        string   `json:"label,omitempty"`        // button text, default "Sign in with SSO"
	Scopes       []string `json:"scopes,omitempty"`       // default openid, email, profile
	// RoleClaim names the claim RequiredRole and AdminRole are looked up
	// in: an array, an object keyed by role (Zitadel) or a space-separated
	// string. A dotted path reaches into objects ("realm_access.roles").
	RoleClaim    string `json:"roleClaim,omitempty"`
	RequiredRole string `json:"requiredRole,omitempty"` // empty: anyone the provider signs in
	AdminRole    string `json:"adminRole,omitempty"`    // empty: admins come from adminEmails only
	// AutoCreate makes an account on the first login of an unknown
	// address. Default true; false lets only existing accounts in.
	AutoCreate *bool `json:"autoCreate,omitempty"`
	// PasswordLogin false hides and refuses password login, registration
	// and password reset. Addresses in adminEmails can still log in with a
	// password, so an admin is not locked out while the provider is down.
	PasswordLogin *bool `json:"passwordLogin,omitempty"`
	// AllowUnverifiedEmail accepts an address the provider does not mark
	// email_verified. Off by default: an unverified address could take
	// over the account of whoever owns it.
	AllowUnverifiedEmail bool `json:"allowUnverifiedEmail,omitempty"`
}

// oidcSettings is the resolved form; the zero value means off.
type oidcSettings struct {
	enabled      bool
	issuer       string
	clientID     string
	clientSecret string // never log it
	label        string
	scopes       []string
	roleClaim    string
	requiredRole string
	adminRole    string
	autoCreate   bool
	// noPasswordLogin is passwordLogin: false. Stored inverted so the zero
	// value (no oidc block, or settings built without resolveOIDC) keeps
	// password login on.
	noPasswordLogin bool
	allowUnverified bool
	redirectURL     string
}

const (
	defaultOIDCLabel     = "Sign in with SSO"
	defaultOIDCRoleClaim = "roles"
	oidcStateCookie      = "cs_oidc_state"
	oidcStateTTL         = 10 * time.Minute
	oidcMaxPending       = 1000
	oidcDiscoverBackoff  = 30 * time.Second
)

func resolveOIDC(c *OIDCConfig, base *url.URL, getenv func(string) string) (oidcSettings, error) {
	if c == nil || !c.Enabled {
		return oidcSettings{}, nil
	}
	s := oidcSettings{
		enabled:         true,
		issuer:          strings.TrimRight(strings.TrimSpace(c.Issuer), "/"),
		clientID:        strings.TrimSpace(c.ClientID),
		clientSecret:    envOrValue(getenv, "CORESCOPE_OIDC_CLIENT_SECRET", c.ClientSecret),
		label:           strings.TrimSpace(c.Label),
		roleClaim:       strings.TrimSpace(c.RoleClaim),
		requiredRole:    strings.TrimSpace(c.RequiredRole),
		adminRole:       strings.TrimSpace(c.AdminRole),
		autoCreate:      c.AutoCreate == nil || *c.AutoCreate,
		noPasswordLogin: c.PasswordLogin != nil && !*c.PasswordLogin,
		allowUnverified: c.AllowUnverifiedEmail,
	}
	iu, err := url.Parse(s.issuer)
	if err != nil || iu.Host == "" || (iu.Scheme != "https" && iu.Hostname() != "localhost" && iu.Hostname() != "127.0.0.1") {
		return oidcSettings{}, errors.New("userManagement.oidc.issuer must be an https URL, e.g. https://id.example.org")
	}
	if s.clientID == "" {
		return oidcSettings{}, errors.New("userManagement.oidc.clientId is required")
	}
	if s.label == "" {
		s.label = defaultOIDCLabel
	}
	if len([]rune(s.label)) > 40 {
		return oidcSettings{}, errors.New("userManagement.oidc.label must be at most 40 characters")
	}
	if s.roleClaim == "" {
		s.roleClaim = defaultOIDCRoleClaim
	}
	s.scopes = []string{"openid", "email", "profile"}
	if len(c.Scopes) > 0 {
		s.scopes = nil
		for _, sc := range c.Scopes {
			if sc = strings.TrimSpace(sc); sc != "" {
				s.scopes = append(s.scopes, sc)
			}
		}
	}
	s.redirectURL = base.String() + "/api/auth/oidc/callback"
	return s, nil
}

// oidcLogin holds the discovered provider and the logins in progress.
type oidcLogin struct {
	set oidcSettings

	mu          sync.Mutex
	provider    *oidc.Provider
	lastFailure time.Time
	pending     map[string]oidcPending // by state
	now         func() time.Time
	// discover is oidc.Discover; tests replace it.
	discover func(context.Context, oidc.Config) (*oidc.Provider, error)
	client   *http.Client
}

type oidcPending struct {
	nonce, verifier, returnTo string
	expires                   time.Time
}

func newOIDCLogin(set oidcSettings) *oidcLogin {
	return &oidcLogin{set: set, pending: map[string]oidcPending{}, now: time.Now, discover: oidc.Discover,
		client: &http.Client{Timeout: 10 * time.Second}}
}

// providerFor discovers the provider on first use, so CoreScope starts even
// while the provider is down. A failure is retried after a short backoff.
func (o *oidcLogin) providerFor(ctx context.Context) (*oidc.Provider, error) {
	o.mu.Lock()
	if o.provider != nil {
		p := o.provider
		o.mu.Unlock()
		return p, nil
	}
	if !o.lastFailure.IsZero() && o.now().Sub(o.lastFailure) < oidcDiscoverBackoff {
		o.mu.Unlock()
		return nil, errors.New("provider unavailable (retrying shortly)")
	}
	o.mu.Unlock()
	// Not tied to the browser request: a client giving up must not count
	// as a provider failure and start the backoff.
	p, err := o.discover(context.WithoutCancel(ctx), oidc.Config{
		Issuer: o.set.issuer, ClientID: o.set.clientID, ClientSecret: o.set.clientSecret,
		RedirectURL: o.set.redirectURL, Scopes: o.set.scopes, HTTPClient: o.client,
	})
	o.mu.Lock()
	defer o.mu.Unlock()
	if err != nil {
		o.lastFailure = o.now()
		return nil, err
	}
	if o.provider == nil {
		o.provider = p
	}
	return o.provider, nil
}

// begin records a login attempt. False when too many are in progress.
func (o *oidcLogin) begin(state string, p oidcPending) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.now()
	if len(o.pending) >= oidcMaxPending {
		for k, v := range o.pending {
			if now.After(v.expires) {
				delete(o.pending, k)
			}
		}
		if len(o.pending) >= oidcMaxPending {
			return false
		}
	}
	o.pending[state] = p
	return true
}

// take removes and returns the attempt for state: each state is single use.
func (o *oidcLogin) take(state string) (oidcPending, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	p, ok := o.pending[state]
	delete(o.pending, state)
	if !ok || o.now().After(p.expires) {
		return oidcPending{}, false
	}
	return p, true
}

// cleanReturn accepts only an in-app hash route, so the login cannot be
// turned into an open redirect.
func cleanReturn(v string) string {
	if !strings.HasPrefix(v, "#/") || len(v) > 200 || strings.ContainsAny(v, "\r\n\\") {
		return "#/account"
	}
	return v
}

func (a *authService) oidcCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: value, Path: "/api/auth/oidc", MaxAge: maxAge,
		HttpOnly: true, Secure: a.set.secureCookie, SameSite: http.SameSiteLaxMode,
	})
}

// oidcFail sends the browser back to the login page with a short code the
// page turns into a message.
func (a *authService) oidcFail(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, a.set.baseURL.String()+"/#/account/login?sso="+url.QueryEscape(code), http.StatusSeeOther)
}

// oidcAllow is allow() for browser navigations: it redirects instead of
// answering JSON.
func (a *authService) oidcAllow(w http.ResponseWriter, r *http.Request) bool {
	// Per IP where the client address is known; otherwise (behind a proxy
	// without trustedProxies) one generous bucket for everyone, so a burst
	// cannot pile up provider round trips.
	l, key := a.oidcGlobal, "oidc"
	if ip, distinct := a.ipr.clientIP(r); distinct && ip != nil {
		l, key = a.oidcLimit, "ip:"+ip.String()
	}
	if ok, _ := l.take(key); !ok {
		a.oidcFail(w, r, "busy")
		return false
	}
	return true
}

// GET /api/auth/oidc/login?return=#/route
func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	a := s.auth
	if !a.oidcAllow(w, r) {
		return
	}
	p, err := a.oidc.providerFor(r.Context())
	if err != nil {
		log.Printf("[users] oidc: discovery of %s: %v", a.set.oidc.issuer, err)
		a.oidcFail(w, r, "unavailable")
		return
	}
	state, nonce, verifier, err := oidc.NewFlow()
	if err != nil {
		a.oidcFail(w, r, "error")
		return
	}
	if !a.oidc.begin(state, oidcPending{nonce: nonce, verifier: verifier,
		returnTo: cleanReturn(r.URL.Query().Get("return")), expires: a.oidc.now().Add(oidcStateTTL)}) {
		a.oidcFail(w, r, "busy")
		return
	}
	// The cookie binds the attempt to this browser: a callback carrying
	// someone else's state (login CSRF) does not match it.
	a.oidcCookie(w, state, int(oidcStateTTL.Seconds()))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, p.AuthURL(state, nonce, verifier), http.StatusFound)
}

// GET /api/auth/oidc/callback?code=&state=
func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	a := s.auth
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	state := q.Get("state")
	c, cerr := r.Cookie(oidcStateCookie)
	a.oidcCookie(w, "", -1)
	if !a.oidcAllow(w, r) {
		return
	}
	if state == "" || cerr != nil || c.Value != state {
		a.oidcFail(w, r, "expired")
		return
	}
	pend, ok := a.oidc.take(state)
	if !ok {
		a.oidcFail(w, r, "expired")
		return
	}
	if e := q.Get("error"); e != "" {
		if e == "access_denied" {
			a.oidcFail(w, r, "denied")
		} else {
			log.Printf("[users] oidc: provider answered error %q", e)
			a.oidcFail(w, r, "error")
		}
		return
	}
	p, err := a.oidc.providerFor(r.Context())
	if err != nil {
		a.oidcFail(w, r, "unavailable")
		return
	}
	tok, err := p.Exchange(r.Context(), q.Get("code"), pend.verifier)
	if err != nil {
		log.Printf("[users] oidc: %v", err)
		a.oidcFail(w, r, "error")
		return
	}
	claims, err := p.Verify(r.Context(), tok.IDToken, pend.nonce)
	if err != nil {
		log.Printf("[users] oidc: %v", err)
		a.oidcFail(w, r, "error")
		return
	}
	// Userinfo fills in what a lean ID token leaves out (Zitadel puts the
	// email and roles there unless the app asserts them in the token).
	if err := p.Userinfo(r.Context(), tok.AccessToken, claims); err != nil {
		log.Printf("[users] oidc: %v", err)
	}
	u, code := a.oidcAccount(claims)
	if u == nil {
		a.oidcFail(w, r, code)
		return
	}
	raw, sess, err := a.st.CreateSession(u.ID, a.set.sessionTTL, r.UserAgent())
	if err != nil {
		a.oidcFail(w, r, "error")
		return
	}
	_ = a.st.TouchLogin(u.ID)
	a.setSessionCookie(w, raw, sess.ExpiresAt)
	a.auditAsync(nil, "user.login", idPtr(u.ID), map[string]string{"method": "oidc"})
	http.Redirect(w, r, a.set.baseURL.String()+"/"+pend.returnTo, http.StatusSeeOther)
}

// oidcAccount maps verified claims to an active account, creating or
// activating it where allowed. On refusal it returns nil and a code for
// the login page.
func (a *authService) oidcAccount(c *oidc.Claims) (*users.User, string) {
	set := a.set.oidc
	if c.Email == "" {
		log.Printf("[users] oidc: no email claim for subject %q (is the email scope granted?)", c.Subject)
		return nil, "no_email"
	}
	if !c.EmailVerified && !set.allowUnverified {
		return nil, "email_unverified"
	}
	email, err := users.NormalizeEmail(c.Email)
	if err != nil {
		return nil, "no_email"
	}
	if set.requiredRole != "" && !c.HasValue(set.roleClaim, set.requiredRole) {
		a.auditAsync(nil, "user.login.failed", nil, map[string]string{"reason": "oidc_role", "method": "oidc"})
		return nil, "not_allowed"
	}
	u, err := a.st.GetByEmail(email)
	switch {
	case errors.Is(err, users.ErrNotFound):
		if !set.autoCreate {
			return nil, "no_account"
		}
		if u, err = a.oidcCreate(email, c); err != nil {
			log.Printf("[users] oidc: create account: %v", err)
			return nil, "error"
		}
	case err != nil:
		log.Printf("[users] oidc: load account: %v", err)
		return nil, "error"
	case u.Status == users.StatusDisabled:
		a.auditAsync(nil, "user.login.failed", idPtr(u.ID), map[string]string{"reason": "disabled", "method": "oidc"})
		return nil, "disabled"
	case u.Status == users.StatusPending:
		// The provider has proven the address, which is what the activation
		// mail would have. The pending password may be a squatter's, so it
		// is replaced by an unusable one before the account goes live.
		if err := a.oidcActivate(u); err != nil {
			log.Printf("[users] oidc: activate user #%d: %v", u.ID, err)
			return nil, "error"
		}
		if u, err = a.st.GetByID(u.ID); err != nil {
			return nil, "error"
		}
	}
	a.oidcSyncRole(u, c)
	return u, ""
}

func (a *authService) oidcCreate(email string, c *oidc.Claims) (*users.User, error) {
	hash, err := unusablePasswordHash()
	if err != nil {
		return nil, err
	}
	u, err := a.st.CreatePending(email, oidcDisplayName(c, email), hash)
	if errors.Is(err, users.ErrEmailTaken) { // a concurrent login created it
		return a.st.GetByEmail(email)
	}
	if err != nil {
		return nil, err
	}
	if err := a.st.Activate(u.ID, a.roleFor(email), nil); err != nil && !errors.Is(err, users.ErrNotFound) {
		return nil, err
	}
	a.audit(nil, "user.register", idPtr(u.ID), map[string]string{"method": "oidc"})
	return a.st.GetByID(u.ID)
}

func (a *authService) oidcActivate(u *users.User) error {
	hash, err := unusablePasswordHash()
	if err != nil {
		return err
	}
	if err := a.st.SetPassword(u.ID, hash); err != nil {
		return err
	}
	if err := a.st.Activate(u.ID, a.roleFor(u.Email), nil); err != nil && !errors.Is(err, users.ErrNotFound) {
		return err
	}
	a.audit(nil, "user.activate", idPtr(u.ID), map[string]string{"method": "oidc"})
	return nil
}

// oidcSyncRole applies adminEmails (always admin) and, when adminRole is
// set, the provider's role: granted makes an admin, withdrawn makes a user
// again, unless that would leave no active admin.
func (a *authService) oidcSyncRole(u *users.User, c *oidc.Claims) {
	want := u.Role
	switch {
	case a.isConfigAdmin(u.Email):
		want = users.RoleAdmin
	case a.set.oidc.adminRole != "":
		want = users.RoleUser
		if c.HasValue(a.set.oidc.roleClaim, a.set.oidc.adminRole) {
			want = users.RoleAdmin
		}
	}
	if want == u.Role {
		return
	}
	if want == users.RoleUser {
		if n, err := a.st.CountActiveAdmins(); err != nil || n <= 1 {
			return
		}
	}
	if err := a.st.SetRole(u.ID, want); err == nil {
		u.Role = want
		a.audit(nil, "user.role.oidc", idPtr(u.ID), map[string]string{"role": string(want)})
	}
}

// oidcDisplayName picks name, then preferred_username, then the address's
// local part, and falls back to "Member" when none is a valid name.
func oidcDisplayName(c *oidc.Claims, email string) string {
	local, _, _ := strings.Cut(email, "@")
	for _, cand := range []string{c.Name, c.PreferredUsername, local} {
		if r := []rune(strings.TrimSpace(cand)); len(r) > 32 {
			cand = string(r[:32])
		}
		if n, err := users.ValidateDisplayName(cand); err == nil {
			return n
		}
	}
	return "Member"
}

// unusablePasswordHash hashes 32 random bytes nobody knows. The account can
// get a real password through "Forgot password" where that is allowed.
func unusablePasswordHash() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return users.HashPassword(base64.RawURLEncoding.EncodeToString(b))
}

// passwordLoginOff answers 403 when userManagement.oidc.passwordLogin is
// false. email, when given, lets adminEmails through.
func (a *authService) passwordLoginOff(w http.ResponseWriter, email string) bool {
	if !a.set.oidc.noPasswordLogin {
		return false
	}
	if email != "" {
		if e, err := users.NormalizeEmail(email); err == nil && a.isConfigAdmin(e) {
			return false
		}
	}
	writeError(w, http.StatusForbidden, fmt.Sprintf("password login is turned off here, use %q", a.set.oidc.label))
	return true
}
