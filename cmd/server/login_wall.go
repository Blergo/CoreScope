package main

// userManagement.requireLogin: the whole site behind the login page.
//
// Without it the dashboard is public and accounts only add features. With
// it, a request without credentials reaches only what a visitor needs to
// log in: the page shell and its static files, the login flow, the client
// configuration and theme, and health checks. Everything else under /api/
// and every WebSocket upgrade answers 401.
//
// Credentials are judged here only as far as "is this someone the site
// knows": a web session, a device token or the operator API key. The
// route behind still applies its own rules (scopes, admin, CSRF).

import (
	"io"
	"net/http"
	"strings"
)

// loginWallOpenPrefixes are /api/ paths that answer without credentials.
// The login flow and what the login page loads first, health checks, and
// the webhooks and broker hooks that carry their own secret.
var loginWallOpenPrefixes = []string{
	"/api/auth/",      // login, register, activation, reset, OIDC, me, logout, device tokens
	"/api/mail/",      // mail provider webhooks (bearer or basic secret)
	"/api/mqtt-hook/", // EMQX authn/authz hooks (hook secret header)
}

var loginWallOpenPaths = map[string]bool{
	"/api/healthz":       true,
	"/api/config/client": true, // tells the page that accounts and the wall are on
	"/api/config/theme":  true, // the login page's look
	"/api/config/cache":  true, // cache TTLs app.js reads at start
}

func loginWallOpen(path string) bool {
	if loginWallOpenPaths[path] {
		return true
	}
	for _, p := range loginWallOpenPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// loginWallOn reports whether the wall applies: accounts on and
// requireLogin set.
func (s *Server) loginWallOn() bool {
	return s.auth != nil && s.auth.set.requireLogin
}

func (s *Server) loginWallMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.loginWallOn() {
			next.ServeHTTP(w, r)
			return
		}
		if s.loginWallBlocks(w, r) {
			writeError(w, http.StatusUnauthorized, "log in to use this site")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w = &privateCacheWriter{ResponseWriter: w}
		}
		next.ServeHTTP(w, r)
	})
}

// loginWallBlocks reports whether r must be refused. Static files pass, so
// the login page can load; /api/ and WebSocket upgrades (accepted at any
// path, see wsOrStatic) need credentials unless the path is open.
func (s *Server) loginWallBlocks(w http.ResponseWriter, r *http.Request) bool {
	upgrade := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	api := strings.HasPrefix(r.URL.Path, "/api/")
	if !upgrade && !api {
		return false
	}
	if r.Method == http.MethodOptions && !upgrade {
		return false // CORS preflight carries no credentials by design
	}
	if api && !upgrade && loginWallOpen(r.URL.Path) {
		return false
	}
	return !s.loginWallKnows(w, r)
}

// loginWallKnows reports whether r carries credentials the site accepts:
// the operator API key, a device token, or a web session.
func (s *Server) loginWallKnows(w http.ResponseWriter, r *http.Request) bool {
	if key := r.Header.Get("X-API-Key"); key != "" {
		return s.cfg != nil && s.cfg.APIKey != "" && constantTimeEqual(key, s.cfg.APIKey) && !IsWeakAPIKey(key)
	}
	if tok, ok := bearerToken(r); ok {
		// 403 is a valid token of an active account whose scopes do not
		// cover this route: still a member. The route applies the scopes.
		_, _, code := s.auth.bearerUser(r, tok)
		return code != http.StatusUnauthorized
	}
	u, _ := s.auth.currentUser(w, r)
	return u != nil
}

// markLoginWall adds data-login-wall to the first <html tag of a page.
func markLoginWall(page []byte) []byte {
	return []byte(strings.Replace(string(page), "<html", `<html data-login-wall="1"`, 1))
}

// privateCacheWriter turns "public" into "private" in an /api/ answer's
// Cache-Control while the wall is up. A few routes (ducting, rf-params,
// known channels, elevation) allow shared caching; behind the wall a CDN
// or proxy must not hand a member's answer to a visitor who is not logged
// in. The browser's own cache keeps working (max-age stays).
type privateCacheWriter struct {
	http.ResponseWriter
	done bool
}

func (p *privateCacheWriter) fix() {
	if p.done {
		return
	}
	p.done = true
	h := p.Header()
	if cc := h.Get("Cache-Control"); cc != "" {
		h.Set("Cache-Control", privateCacheControl(cc))
	}
}

// privateCacheControl replaces each public directive with private.
func privateCacheControl(cc string) string {
	parts := strings.Split(cc, ",")
	for i, part := range parts {
		if strings.EqualFold(strings.TrimSpace(part), "public") {
			parts[i] = strings.Replace(part, strings.TrimSpace(part), "private", 1)
		}
	}
	return strings.Join(parts, ",")
}

func (p *privateCacheWriter) WriteHeader(code int) {
	p.fix()
	p.ResponseWriter.WriteHeader(code)
}

func (p *privateCacheWriter) Write(b []byte) (int, error) {
	p.fix()
	return p.ResponseWriter.Write(b)
}

// ReadFrom keeps io.Copy on the underlying writer's ReadFrom.
func (p *privateCacheWriter) ReadFrom(src io.Reader) (int64, error) {
	p.fix()
	return io.Copy(p.ResponseWriter, src)
}

// Flush keeps streaming answers working.
func (p *privateCacheWriter) Flush() {
	p.fix()
	if f, ok := p.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (p *privateCacheWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }
