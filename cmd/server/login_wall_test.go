package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/meshcore-analyzer/users"
)

// wallFixture is the auth fixture with the login wall in front of a stand-in
// for the rest of the site: any path the auth routes do not take answers 200
// "site", so a 200 there means the wall let the request through.
func wallFixture(t *testing.T, on bool) *authFixture {
	t.Helper()
	f := newAuthFixture(t, "admin@example.org")
	f.srv.auth.set.requireLogin = on
	r := mux.NewRouter()
	r.Use(f.srv.loginWallMiddleware)
	f.srv.registerAuthRoutes(r)
	r.PathPrefix("/").HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("site")) })
	f.router = r
	return f
}

func reachedSite(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusOK && w.Body.String() == "site"
}

func TestLoginWallBlocksAnonymousAPIAndWebSocket(t *testing.T) {
	f := wallFixture(t, true)
	for _, p := range []string{"/api/nodes", "/api/packets?limit=5", "/api/observers", "/api/stats", "/api/config/map", "/api/unknown"} {
		if w := f.do("GET", p, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("GET %s: %d, want 401", p, w.Code)
		}
	}
	// WebSocket upgrades are accepted at any path (wsOrStatic).
	for _, p := range []string{"/ws", "/", "/anything"} {
		w := f.do("GET", p, nil, header("Upgrade", "websocket"), header("Connection", "Upgrade"))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("upgrade %s: %d, want 401", p, w.Code)
		}
	}
}

func TestLoginWallLeavesLoginFlowAndPageOpen(t *testing.T) {
	f := wallFixture(t, true)
	for _, p := range []string{"/", "/index.html", "/app.js", "/style.css", "/icons/phosphor-sprite.svg",
		"/api/healthz", "/api/config/client", "/api/config/theme", "/api/config/cache"} {
		if w := f.do("GET", p, nil); !reachedSite(w) {
			t.Errorf("GET %s: %d %q, want the site", p, w.Code, w.Body.String())
		}
	}
	// The auth routes themselves answer (not the wall's 401 text).
	w := f.do("GET", "/api/auth/me", nil)
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "log in to use this site") {
		t.Fatalf("/api/auth/me: %d %s", w.Code, w.Body)
	}
	// Registration and login still work through the wall.
	c := f.registerAndActivate(t, "member@example.org", "Member", "correct-horse-1")
	if c.cookie == nil {
		t.Fatal("no session after activation")
	}
	// CORS preflight carries no credentials.
	if w := f.do("OPTIONS", "/api/nodes", nil); !reachedSite(w) {
		t.Errorf("preflight: %d", w.Code)
	}
}

func TestLoginWallLetsMembersThrough(t *testing.T) {
	f := wallFixture(t, true)
	c := f.registerAndActivate(t, "member@example.org", "Member", "correct-horse-1")
	if w := f.do("GET", "/api/nodes", nil, as(c)); !reachedSite(w) {
		t.Fatalf("session: %d", w.Code)
	}
	if w := f.do("GET", "/ws", nil, as(c), header("Upgrade", "websocket")); !reachedSite(w) {
		t.Fatalf("session websocket: %d", w.Code)
	}
	// A device token passes, even on a route outside its scopes: the route
	// applies those.
	w := f.do("POST", "/api/auth/device-token", deviceTokenRequest{Email: "member@example.org", Password: "correct-horse-1", DeviceName: "rx"})
	expectStatus(t, w, http.StatusOK)
	tok := decode[deviceTokenResponse](t, w).Token
	if w := f.do("GET", "/api/nodes", nil, header("Authorization", "Bearer "+tok)); !reachedSite(w) {
		t.Fatalf("device token: %d", w.Code)
	}
	// The operator API key passes.
	if w := f.do("GET", "/api/nodes", nil, header("X-API-Key", testAPIKey)); !reachedSite(w) {
		t.Fatalf("api key: %d", w.Code)
	}
}

func TestLoginWallRefusesBadCredentials(t *testing.T) {
	f := wallFixture(t, true)
	for name, mod := range map[string]reqMod{
		"made-up bearer":  header("Authorization", "Bearer not-a-token"),
		"wrong api key":   header("X-API-Key", "wrong-key-of-decent-length"),
		"made-up cookie":  func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "nope"}) },
		"basic auth only": header("Authorization", "Basic dXNlcjpwYXNz"),
	} {
		if w := f.do("GET", "/api/nodes", nil, mod); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, w.Code)
		}
	}
	// A web session token sent as a bearer is not a device token.
	c := f.registerAndActivate(t, "member@example.org", "Member", "correct-horse-1")
	if w := f.do("GET", "/api/nodes", nil, header("Authorization", "Bearer "+c.cookie.Value)); w.Code != http.StatusUnauthorized {
		t.Errorf("web token as bearer: %d", w.Code)
	}
	// A disabled account's session stops working.
	u, err := f.st.GetByEmail("member@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetStatus(u.ID, users.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if w := f.do("GET", "/api/nodes", nil, as(c)); w.Code != http.StatusUnauthorized {
		t.Errorf("disabled account: %d", w.Code)
	}
}

func TestLoginWallOffChangesNothing(t *testing.T) {
	f := wallFixture(t, false)
	for _, p := range []string{"/api/nodes", "/api/packets", "/"} {
		if w := f.do("GET", p, nil); !reachedSite(w) {
			t.Errorf("GET %s with the wall off: %d", p, w.Code)
		}
	}
	if w := f.do("GET", "/ws", nil, header("Upgrade", "websocket")); !reachedSite(w) {
		t.Errorf("websocket with the wall off: %d", w.Code)
	}
	// Accounts off altogether: no auth service, the middleware is a no-op.
	srv := &Server{cfg: &Config{}}
	h := srv.loginWallMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("site")) }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/nodes", nil))
	if !reachedSite(w) {
		t.Errorf("accounts off: %d", w.Code)
	}
}

func TestLoginWallClientConfigAndResolve(t *testing.T) {
	f := wallFixture(t, true)
	if cu := f.srv.clientUserManagement(); cu == nil || !cu.RequireLogin {
		t.Fatalf("client config: %+v", cu)
	}
	f.srv.auth.set.requireLogin = false
	if cu := f.srv.clientUserManagement(); cu == nil || cu.RequireLogin {
		t.Fatalf("client config with the wall off: %+v", cu)
	}
}

func TestLoginWallMarksIndexOnly(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("index.html", `<!DOCTYPE html><html lang="en"><body>__BUST__</body></html>`)
	write("area-map.html", `<!DOCTYPE html><html lang="en"><body></body></html>`)
	fs := http.FileServer(http.Dir(root))
	get := func(h http.Handler, path string) string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w.Body.String()
	}
	on := spaHandler(root, fs, "https://cs.example.org", spaOptions{loginWall: true})
	for _, p := range []string{"/", "/index.html", "/some/spa/route"} {
		if body := get(on, p); !strings.Contains(body, `<html data-login-wall="1" lang="en">`) {
			t.Errorf("%s not marked: %s", p, body)
		}
	}
	if body := get(on, "/area-map.html"); strings.Contains(body, "data-login-wall") {
		t.Errorf("tool page marked: %s", body)
	}
	off := spaHandler(root, fs, "https://cs.example.org")
	if body := get(off, "/"); strings.Contains(body, "data-login-wall") {
		t.Errorf("marked with the wall off: %s", body)
	}
}

func TestLoginWallMakesSharedCachingPrivate(t *testing.T) {
	f := newAuthFixture(t, "admin@example.org")
	f.srv.auth.set.requireLogin = true
	r := mux.NewRouter()
	r.Use(f.srv.loginWallMiddleware)
	f.srv.registerAuthRoutes(r)
	r.HandleFunc("/api/ducting", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write([]byte("{}"))
	})
	r.HandleFunc("/api/nodes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
	})
	r.PathPrefix("/").HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
	})
	f.router = r
	c := f.registerAndActivate(t, "member@example.org", "Member", "correct-horse-1")
	if got := f.do("GET", "/api/ducting", nil, as(c)).Header().Get("Cache-Control"); got != "private, max-age=300" {
		t.Errorf("ducting: %q", got)
	}
	if got := f.do("GET", "/api/nodes", nil, as(c)).Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("no-store changed: %q", got)
	}
	// Static files stay as they are.
	if got := f.do("GET", "/app.js", nil).Header().Get("Cache-Control"); got != "public, max-age=60" {
		t.Errorf("static: %q", got)
	}
	// Wall off: untouched.
	f.srv.auth.set.requireLogin = false
	if got := f.do("GET", "/api/ducting", nil).Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Errorf("wall off: %q", got)
	}
}

func TestPrivateCacheControl(t *testing.T) {
	for in, want := range map[string]string{
		"public, max-age=300":  "private, max-age=300",
		"max-age=30, PUBLIC":   "max-age=30, private",
		"no-store":             "no-store",
		"public":               "private",
		"no-cache, public-ish": "no-cache, public-ish",
	} {
		if got := privateCacheControl(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
