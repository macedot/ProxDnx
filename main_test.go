package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestApp(domains []Record) *App {
	return &App{
		cfg: Config{
			BaseURL:  "http://127.0.0.1:8008",
			Bridge:   "vmbr0",
			Static:   true,
			HTTP:     true,
			APIAddr:  "127.0.0.1:9973",
			Path:     "/tmp/fake-config.yaml",
			Interval: time.Minute,
			Caddy:    true,
			Avahi:    true,
		},
		log:     log.New(io.Discard, "", 0),
		domains: domains,
		stats:   CycleStats{At: time.Unix(1700000000, 0), Kept: 1, Total: 1},
	}
}

func get(t *testing.T, h http.Handler, path string) (*http.Response, string) {
	t.Helper()
	return getReq(t, h, mustReq(t, path))
}

// getReq serves h once and issues req against it (URL retargeted to the
// httptest server, headers and body preserved).
func getReq(t *testing.T, h http.Handler, req *http.Request) (*http.Response, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	var body io.Reader
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	out, err := http.NewRequest(req.Method, srv.URL+req.URL.RequestURI(), body)
	if err != nil {
		t.Fatal(err)
	}
	out.Header = req.Header.Clone()
	resp, err := http.DefaultClient.Do(out)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestRoutesHealthz(t *testing.T) {
	resp, body := get(t, newTestApp(nil).routes(), "/healthz")
	if resp.StatusCode != 200 || body != "ok" {
		t.Fatalf("healthz: %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("nosniff header missing")
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("cache-control header missing")
	}
}

func TestRoutesPortal(t *testing.T) {
	resp, body := get(t, newTestApp(nil).routes(), "/")
	if resp.StatusCode != 200 {
		t.Fatalf("portal: %d", resp.StatusCode)
	}
	if !strings.Contains(body, "ProxDnx") {
		t.Error("portal HTML missing")
	}
	if resp.Header.Get("Content-Type") == "" || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Errorf("content-type: %q", resp.Header.Get("Content-Type"))
	}
}

func TestRoutesDomains(t *testing.T) {
	app := newTestApp([]Record{
		{Domain: "immich.local", Service: "Immich", Name: "immich", IP: "10.0.0.5", Port: 2283},
	})
	resp, body := get(t, app.routes(), "/api/domains")
	if resp.StatusCode != 200 {
		t.Fatalf("domains: %d", resp.StatusCode)
	}
	var out struct {
		Count      int      `json:"count"`
		UpdatedAt  string   `json:"updated_at"`
		DomainList []Record `json:"domains"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode: %v (%q)", err, body)
	}
	if out.Count != 1 || len(out.DomainList) != 1 || out.DomainList[0].Domain != "immich.local" {
		t.Errorf("domains payload wrong: %q", body)
	}

	// empty app: zero count, still valid JSON
	resp2, body2 := get(t, newTestApp(nil).routes(), "/api/domains")
	if resp2.StatusCode != 200 {
		t.Fatalf("empty domains: %d", resp2.StatusCode)
	}
	var out2 struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal([]byte(body2), &out2)
	if out2.Count != 0 {
		t.Errorf("empty count: %d (%q)", out2.Count, body2)
	}
}

func TestRoutesStatic(t *testing.T) {
	resp, body := get(t, newTestApp(nil).routes(), "/api/static")
	if resp.StatusCode != 200 {
		t.Fatalf("static: %d", resp.StatusCode)
	}
	var out struct {
		Enabled bool          `json:"enabled"`
		Routes  []StaticRoute `json:"routes"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode: %v (%q)", err, body)
	}
	if !out.Enabled {
		t.Error("static must be enabled")
	}
	if len(out.Routes) != 3 {
		t.Fatalf("routes: %d", len(out.Routes))
	}
	if out.Routes[0].Upstream == "" || !strings.HasSuffix(out.Routes[0].Upstream, ":8006") {
		t.Errorf("pve upstream: %q", out.Routes[0].Upstream)
	}
	// the dashboard lists itself as the third static entry (portal-flagged,
	// hidden from the json but present for the card)
	if out.Routes[2].Label != "ProxDnx" || out.Routes[2].Names[0] != "apps."+hostLabel()+".local" {
		t.Errorf("dashboard route missing: %+v", out.Routes[2])
	}
	found := false
	for _, n := range out.Routes[1].Names {
		if n == "menux."+hostLabel()+".local" {
			found = true
		}
	}
	if !found {
		t.Errorf("menux names missing: %v", out.Routes[1].Names)
	}

	app := newTestApp(nil)
	app.cfg.Static = false
	_, body2 := get(t, app.routes(), "/api/static")
	if strings.Contains(body2, `"enabled":true`) {
		t.Errorf("disabled static must report enabled=false: %q", body2)
	}
}

func TestRoutesStatus(t *testing.T) {
	resp, body := get(t, newTestApp(nil).routes(), "/api/status")
	if resp.StatusCode != 200 {
		t.Fatalf("status: %d", resp.StatusCode)
	}
	var out struct {
		IntervalSeconds float64 `json:"interval_seconds"`
		Caddy           bool    `json:"caddy"`
		Avahi           bool    `json:"avahi"`
		Config          string  `json:"config"`
		LastCycle       struct {
			At    time.Time `json:"at"`
			Total int       `json:"total"`
		} `json:"last_cycle"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode: %v (%q)", err, body)
	}
	if out.IntervalSeconds != 60 || !out.Caddy || !out.Avahi || out.Config == "" || out.LastCycle.Total != 1 {
		t.Errorf("status payload wrong: %q", body)
	}
}

// TestRoutesPublicVersion: the ProxMenux plugin Catalog shows the installed
// version by asking the app without a token. With auth on the route must
// answer anyway — and it is the only route that opens up besides /healthz.
func TestRoutesPublicVersion(t *testing.T) {
	old := version
	defer func() { version = old }()
	version = "v9.9.9"

	app := newTestApp(nil)
	app.cfg.APIToken = "s3cret"
	h := app.routes()

	resp, body := get(t, h, "/api/public/version")
	if resp.StatusCode != 200 {
		t.Fatalf("public version: %d %q", resp.StatusCode, body)
	}
	if want := `{"version":"v9.9.9"}`; strings.TrimSpace(body) != want {
		t.Errorf("body = %q, want %s", body, want)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content-type = %q, want application/json", ct)
	}
	for _, path := range []string{"/api/status", "/api/domains", "/"} {
		if resp, _ := get(t, h, path); resp.StatusCode != 401 {
			t.Errorf("GET %s without token = %d, want 401 (only /healthz and the version are open)", path, resp.StatusCode)
		}
	}

	// auth off: the same answer
	app.cfg.APIToken = ""
	if resp, _ := get(t, app.routes(), "/api/public/version"); resp.StatusCode != 200 {
		t.Errorf("open mode: %d, want 200", resp.StatusCode)
	}
}

func TestOpenPath(t *testing.T) {
	for _, p := range []string{"/healthz", "/api/public/version"} {
		if !openPath(p) {
			t.Errorf("%s must be open", p)
		}
	}
	for _, p := range []string{"", "/", "/api", "/api/status", "/api/public", "/api/public/version/other", "/api/public/versionx"} {
		if openPath(p) {
			t.Errorf("%q must NOT be open", p)
		}
	}
}

func TestRoutesMethodAnd404(t *testing.T) {
	h := newTestApp(nil).routes()
	srv := httptest.NewServer(h)
	defer srv.Close()

	for _, path := range []string{"/api/domains", "/api/static", "/api/status", "/api/public/version"} {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: got %d, want 405", path, resp.StatusCode)
		}
	}
	resp, err := http.Get(srv.URL + "/api/bogus")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path: got %d, want 404", resp.StatusCode)
	}
}

func TestPortalShowsVersion(t *testing.T) {
	old := version
	defer func() { version = old }()
	version = "v9.9.9"
	off := portalHTML(false)
	if !strings.Contains(off, `generated by proxdnx <b id="ver">v9.9.9</b>`) {
		t.Error("portal footer must show the release version")
	}
	if strings.Contains(off, "__VERSION__") {
		t.Error("version placeholder leaked into rendered page")
	}
}

func TestGenerateToken(t *testing.T) {
	t1, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	t2, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(t1) < 40 {
		t.Errorf("token too short (%d chars): %q", len(t1), t1)
	}
	if t1 == t2 {
		t.Error("two generated tokens must differ")
	}
	for _, r := range t1 {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			t.Errorf("token must be URL-safe, got %q", t1)
			break
		}
	}
}

func TestEnsureAPIToken(t *testing.T) {
	logs := []string{}
	logf := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }

	// empty: generated, persisted, stable across a re-resolve from the file
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := defaultConfig()
	cfg.Path = path
	if err := saveConfig(path, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.APIToken = ""
	before := cfg.APIToken
	ensureAPIToken(&cfg, logf)
	if cfg.APIToken == "" || cfg.APIToken == before {
		t.Fatalf("empty api_token must generate a token: %q", cfg.APIToken)
	}
	var persisted struct{ APIToken string }
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "api_token" {
			persisted.APIToken = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	if persisted.APIToken != cfg.APIToken {
		t.Fatalf("generated token not persisted: config %q vs memory %q", persisted.APIToken, cfg.APIToken)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "generated") {
		t.Errorf("first-run must log the generation: %v", logs)
	}

	// preset: untouched
	logs = nil
	cfg2 := defaultConfig()
	cfg2.APIToken = "preset"
	ensureAPIToken(&cfg2, logf)
	if cfg2.APIToken != "preset" || len(logs) != 0 {
		t.Errorf("preset token must be left alone: %q %v", cfg2.APIToken, logs)
	}

	// "none": explicit open mode
	cfg3 := defaultConfig()
	cfg3.APIToken = apiTokenOff
	ensureAPIToken(&cfg3, logf)
	if cfg3.APIToken != "" {
		t.Errorf("none must disable auth: %q", cfg3.APIToken)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "OPEN") {
		t.Errorf("open mode must be logged loudly: %v", logs)
	}
}

func TestRequireTokenAuthForm(t *testing.T) {
	app := newTestApp(nil)
	app.cfg.APIToken = "s3cret"
	h := app.routes()

	// browser hitting the portal: 401 + HTML token form
	req := mustReq(t, "/")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, body := getReq(t, h, req)
	if resp.StatusCode != 401 || !strings.Contains(body, "<form") {
		t.Errorf("browser without token must get the form: %d %q", resp.StatusCode, body[:min(120, len(body))])
	}
	// API client (no HTML accept): JSON 401
	resp, body = get(t, h, "/api/domains")
	if resp.StatusCode != 401 || !strings.Contains(body, `"error"`) {
		t.Errorf("API client must get JSON 401: %d %q", resp.StatusCode, body)
	}
	// wrong token on the portal path stays JSON too (not a browser)
	req = mustReq(t, "/?token=wrong")
	resp, body = getReq(t, h, req)
	if resp.StatusCode != 401 || strings.Contains(body, "<form") {
		t.Errorf("non-browser request must not get the form: %d", resp.StatusCode)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestApplyNameOverrides(t *testing.T) {
	recs := []Record{
		{Service: "Sonarr", Slug: "sonarr", Domain: "sonarr.local"},
		{Service: "Immich", Slug: "immich", Domain: "immich.local"},
	}
	names := map[string]string{"sonarr": "media"}
	applyNameOverrides(recs, names)
	if recs[0].effSlug != "media" || recs[0].Domain != "media.local" {
		t.Errorf("override not applied: %+v", recs[0])
	}
	if recs[0].Service != "Sonarr" {
		t.Errorf("service name must never change: %+v", recs[0])
	}
	if recs[1].effSlug != "immich" || recs[1].Domain != "immich.local" {
		t.Errorf("non-overridden record changed: %+v", recs[1])
	}
	// dedupe must publish the effective slug
	sites := dedupeSites(recs)
	if _, ok := sites["media"]; !ok {
		t.Errorf("dedupeSites must use the effective slug, have %v", sites)
	}
}

func TestNamesAPI(t *testing.T) {
	app := newTestApp([]Record{
		{Domain: "sonarr.local", Slug: "sonarr", Service: "Sonarr", IP: "10.4.2.150", Port: 8989},
		{Domain: "immich.local", Slug: "immich", Service: "Immich", IP: "10.4.2.119", Port: 2283},
	})
	app.namesPath = filepath.Join(t.TempDir(), "names.json")
	app.names = map[string]string{}
	h := app.routes()

	post := func(body string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, "http://api/api/names", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		return getReq(t, h, req)
	}

	// rename ok
	resp, body := post(`{"slug":"sonarr","name":"Media"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("rename: %d %s", resp.StatusCode, body)
	}
	if _, ok := app.names["sonarr"]; !ok || app.names["sonarr"] != "media" {
		t.Errorf("override not stored: %v", app.names)
	}
	resp, body = get(t, h, "/api/domains")
	if !strings.Contains(body, `"domain":"media.local"`) || !strings.Contains(body, `"slug":"sonarr"`) {
		t.Errorf("renamed domain missing (slug key must stay): %s", body)
	}
	if strings.Contains(body, `"service":"Media"`) {
		t.Error("service name must not change")
	}
	// persisted
	b, err := os.ReadFile(app.namesPath)
	if err != nil || !strings.Contains(string(b), `"media"`) {
		t.Errorf("names.json not persisted: %v %s", err, b)
	}

	// invalid charset
	if resp, _ = post(`{"slug":"sonarr","name":"not ok!"}`); resp.StatusCode != 400 {
		t.Errorf("invalid name must 400, got %d", resp.StatusCode)
	}
	// reserved static-infrastructure name: the host label (newTestApp runs
	// with static on; menux/proxmenux are no longer reserved — their
	// single-label aliases are retired)
	if resp, _ = post(fmt.Sprintf(`{"slug":"sonarr","name":%q}`, hostLabel())); resp.StatusCode != 409 {
		t.Errorf("reserved name must 409, got %d", resp.StatusCode)
	}
	// collision with another app's slug
	if resp, _ = post(`{"slug":"sonarr","name":"immich"}`); resp.StatusCode != 409 {
		t.Errorf("collision must 409, got %d", resp.StatusCode)
	}
	// unknown slug
	if resp, _ = post(`{"slug":"nope","name":"whatever"}`); resp.StatusCode != 404 {
		t.Errorf("unknown slug must 404, got %d", resp.StatusCode)
	}
	// no-op
	if resp, _ = post(`{"slug":"sonarr","name":"media.local"}`); resp.StatusCode != 400 {
		t.Errorf("no-change rename must 400, got %d", resp.StatusCode)
	}

	// revert via DELETE
	req, _ := http.NewRequest(http.MethodDelete, "http://api/api/names", strings.NewReader(`{"slug":"sonarr"}`))
	req.Header.Set("Content-Type", "application/json")
	if resp, _ = getReq(t, h, req); resp.StatusCode != 200 {
		t.Errorf("delete override: %d", resp.StatusCode)
	}
	resp, body = get(t, h, "/api/domains")
	if !strings.Contains(body, `"domain":"sonarr.local"`) {
		t.Errorf("revert failed: %s", body)
	}
	if _, ok := app.names["sonarr"]; ok {
		t.Error("override not removed")
	}
}

func TestLoopbackHost(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1": true,
		"::1":       true,
		"":          false, // wildcard bind
		"0.0.0.0":   false,
		"10.4.2.5":  false,
		"junk":      false,
	}
	for in, want := range cases {
		if got := loopbackHost(in); got != want {
			t.Errorf("loopbackHost(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestRequireToken(t *testing.T) {
	// no token configured: everything open
	app := newTestApp(nil)
	h := app.routes()
	for _, path := range []string{"/", "/api/domains", "/healthz"} {
		if resp, _ := get(t, h, path); resp.StatusCode != 200 {
			t.Errorf("open mode: GET %s = %d, want 200", path, resp.StatusCode)
		}
	}

	// token configured: every route but /healthz demands the token
	app.cfg.APIToken = "s3cret"
	h = app.routes()
	if resp, _ := get(t, h, "/api/domains"); resp.StatusCode != 401 {
		t.Errorf("missing token: %d, want 401", resp.StatusCode)
	}
	if resp, _ := get(t, h, "/"); resp.StatusCode != 401 {
		t.Errorf("portal without token: %d, want 401", resp.StatusCode)
	}
	if resp, _ := get(t, h, "/healthz"); resp.StatusCode != 200 {
		t.Errorf("healthz must stay open for healthchecks: %d", resp.StatusCode)
	}
	if resp, _ := get(t, h, "/api/domains?token=wrong"); resp.StatusCode != 401 {
		t.Errorf("wrong token: %d, want 401", resp.StatusCode)
	}
	for name, req := range map[string]*http.Request{
		"bearer":    withHeader(mustReq(t, "/api/domains"), "Authorization", "Bearer s3cret"),
		"apiheader": withHeader(mustReq(t, "/api/domains"), "X-API-Token", "s3cret"),
	} {
		resp, _ := getReq(t, h, req)
		if resp.StatusCode != 200 {
			t.Errorf("%s token: %d, want 200", name, resp.StatusCode)
		}
	}
	// the URL channel is gone: a token in a query string must NOT authenticate
	if resp, _ := get(t, h, "/api/domains?token=s3cret"); resp.StatusCode != 401 {
		t.Errorf("query-token auth must be gone: %d, want 401", resp.StatusCode)
	}
}

// getReqNoFollow is getReq without redirect following (for login flows).
func getReqNoFollow(t *testing.T, h http.Handler, req *http.Request) (*http.Response, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	var body io.Reader
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	out, err := http.NewRequest(req.Method, srv.URL+req.URL.RequestURI(), body)
	if err != nil {
		t.Fatal(err)
	}
	out.Header = req.Header.Clone()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(out)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestLoginSessionFlow(t *testing.T) {
	app := newTestApp(nil)
	app.cfg.APIToken = "s3cret"
	h := app.routes()

	// wrong token: redirect back, no session cookie
	req, _ := http.NewRequest(http.MethodPost, "http://api/api/login", strings.NewReader("token=wrong"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, _ := getReqNoFollow(t, h, req)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("failed login: %d, want 303", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			t.Error("failed login must not set a session cookie")
		}
	}

	// correct token: 303 + session cookie, then the cookie authenticates
	req, _ = http.NewRequest(http.MethodPost, "http://api/api/login", strings.NewReader("token=s3cret"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, _ = getReqNoFollow(t, h, req)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d, want 303", resp.StatusCode)
	}
	var sess *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			sess = c
		}
	}
	if sess == nil {
		t.Fatal("login must set the session cookie")
	}
	if !sess.HttpOnly {
		t.Error("session cookie must be HttpOnly")
	}
	req, _ = http.NewRequest(http.MethodGet, "http://api/api/domains", nil)
	req.AddCookie(sess)
	if resp, _ = getReq(t, h, req); resp.StatusCode != 200 {
		t.Errorf("session cookie must authenticate: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, "http://api/", nil)
	req.Header.Set("Accept", "text/html")
	req.AddCookie(sess)
	resp, _ = getReq(t, h, req)
	if resp.StatusCode != 200 {
		t.Errorf("portal with session: %d, want 200", resp.StatusCode)
	}

	// tampered session id: rejected
	req, _ = http.NewRequest(http.MethodGet, "http://api/api/domains", nil)
	bad := *sess
	bad.Value = sess.Value[:8] + "tampered"
	req.AddCookie(&bad)
	if resp, _ = getReq(t, h, req); resp.StatusCode != 401 {
		t.Errorf("tampered session must 401, got %d", resp.StatusCode)
	}
}

func mustReq(t *testing.T, path string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, "http://api"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func withHeader(r *http.Request, k, v string) *http.Request {
	r.Header.Set(k, v)
	return r
}

func TestSecureHeaders(t *testing.T) {
	app := newTestApp(nil)
	srv := httptest.NewServer(app.routes())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff")
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("missing no-store")
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Error("missing frame-deny")
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("missing CSP")
	}
	// the token login form POSTs to /api/login: form-action must allow the
	// same origin ('none' blocks the submission in every enforcing browser
	// and locks users out of the dashboard)
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "form-action 'self'") {
		t.Errorf("form-action must be 'self' for the login form, got %q", resp.Header.Get("Content-Security-Policy"))
	}
}

func TestSetStats(t *testing.T) {
	app := newTestApp(nil)
	app.setStats(CycleStats{Total: 7})
	if app.stats.Total != 7 {
		t.Errorf("setStats: %+v", app.stats)
	}
}

// TestLoadEffectiveConfig exercises the real precedence chain:
// defaults < config file < env < CLI flags, plus the fast-fail validation.
func TestLoadEffectiveConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := "url: http://10.1.1.1:8008\ninterval: 5s\nstatic: false\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	old := os.Args
	defer func() { os.Args = old }()

	os.Args = []string{"proxdnx", "--config", path}
	c, err := loadEffectiveConfig()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.BaseURL != "http://10.1.1.1:8008" || c.Interval != 5*time.Second || c.Static {
		t.Errorf("file values not applied: %+v", c)
	}
	if c.Path != path {
		t.Errorf("path not resolved: %q", c.Path)
	}

	// flag beats file
	os.Args = []string{"proxdnx", "--config", path, "-static", "-caddy"}
	c, err = loadEffectiveConfig()
	if err != nil {
		t.Fatalf("load with flags: %v", err)
	}
	if !c.Static || !c.Caddy {
		t.Errorf("flags must override file: static=%v caddy=%v", c.Static, c.Caddy)
	}

	// invalid file -> startup refused
	if err := os.WriteFile(path, []byte("bridge: bad;name\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"proxdnx", "--config", path}
	if _, err = loadEffectiveConfig(); err == nil {
		t.Error("invalid bridge must refuse startup")
	}

	// malformed -interval must refuse startup, not silently use the default
	if err := os.WriteFile(path, []byte("url: http://10.1.1.1:8008\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"proxdnx", "--config", path, "-interval", "garbage"}
	if _, err = loadEffectiveConfig(); err == nil || !strings.Contains(err.Error(), "interval") {
		t.Errorf("bad --interval must fail loudly: %v", err)
	}
}

func TestRunExec(t *testing.T) {
	if err := run("true"); err != nil {
		t.Errorf("true: %v", err)
	}
	err := run("sh", "-c", "echo boom >&2; exit 3")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("failing command must carry stderr: %v", err)
	}
}

// TestCycleUpdatesState runs the real diff/state machinery against a stub
// monitor API with all writers disabled — no /etc writes, no caddy reload.
func TestCycleUpdatesState(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/vms", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"vmid":5,"name":"sonarr","status":"running","type":"lxc","ips":["10.4.2.150"],
			 "app_watches":[{"name":"Sonarr","ports":[{"port":8989}]}]}
		]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := Config{BaseURL: srv.URL, Network: "10.4.2.0/24"} // writers off
	app := &App{cfg: cfg, client: NewClient(cfg), log: log.New(io.Discard, "", 0)}
	ctx := context.Background()

	if err := app.cycle(ctx); err != nil {
		t.Fatalf("cycle 1: %v", err)
	}
	if len(app.domains) != 1 || app.stats.Added != 1 || app.stats.Total != 1 {
		t.Fatalf("cycle 1 state: %+v %+v", app.domains, app.stats)
	}
	// identical second cycle: everything kept, nothing changed
	if err := app.cycle(ctx); err != nil {
		t.Fatalf("cycle 2: %v", err)
	}
	if app.stats.Kept != 1 || app.stats.Added != 0 || app.stats.Changed != 0 {
		t.Errorf("cycle 2 diff wrong: %+v", app.stats)
	}

	// a dying monitor must not corrupt the last known good state
	srv.Close()
	if err := app.cycle(ctx); err == nil {
		t.Fatal("expected error after server close")
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if len(app.domains) != 1 {
		t.Errorf("failed cycle must keep last good state: %+v", app.domains)
	}
	if app.stats.Error == "" {
		t.Error("stats.Error must be set on failure")
	}
}

func TestSetupLogging(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "logs", "proxdnx.log")
	lg := setupLogging(path)
	lg.Printf("hello-log")
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "hello-log") {
		t.Errorf("log file not written: %v %q", err, data)
	}
	// the startup log carries the generated api_token: root-only, always
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("log file must be 0600: %v (err=%v)", fi.Mode().Perm(), err)
	}
	// a pre-existing wider-mode log must be tightened, not appended to as-is
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	setupLogging(path)
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("pre-existing 0644 log must be tightened to 0600, got %v", fi.Mode().Perm())
	}
	// unwritable path: must not panic, returns stdout-only logger
	if lg := setupLogging(filepath.Join(dir, "missing-dir", "x.log")); lg == nil {
		t.Error("setupLogging must always return a logger")
	}
	// empty path: stdout only
	if lg := setupLogging(""); lg == nil {
		t.Error("empty path must still return a logger")
	}
}

func TestRequireActiveRefusesUnknown(t *testing.T) {
	// whatever the platform does with an unknown unit, the answer must be an
	// error — never a silent pass
	if err := requireActive("proxdnx-no-such-unit-xyz"); err == nil {
		t.Error("unknown unit must fail requireActive")
	}
}

func TestPortalHTML(t *testing.T) {
	off := portalHTML(false)
	if !strings.Contains(off, "const FORCE_HTTPS=false;") {
		t.Error("force=false must bake false into the page")
	}
	if strings.Contains(off, "__FORCE_HTTPS__") {
		t.Error("placeholder leaked into rendered page")
	}
	on := portalHTML(true)
	if !strings.Contains(on, "const FORCE_HTTPS=true;") {
		t.Error("force=true must bake true into the page")
	}
	// app cards and infrastructure cards must derive the protocol from
	// the page access, never hardcode it (app cards build the link with
	// link.href, the static section with a template string)
	if n := strings.Count(off, `href="'+proto()+'//`) + strings.Count(off, `link.href=proto()+"//"`); n != 2 {
		t.Errorf("cards must use proto() for app + static sections, got %d", n)
	}
	// no section may hardcode https links — every card derives the
	// protocol from the page access
	if n := strings.Count(off, `href="https://'+`); n != 0 {
		t.Errorf("portal must not hardcode https links, found %d sites", n)
	}
	// the domain URL must be a plain link that opens in a new tab — never
	// a click-hijacked edit trigger (the link itself must carry no
	// onclick; edits live on the card's click/keydown handlers)
	if strings.Contains(off, `link.onclick`) {
		t.Error("portal must not attach an onclick handler to the domain link — the URL must navigate")
	}
	if n := strings.Count(off, `target="_blank"`); n < 2 {
		t.Errorf("service URLs (app + static cards) must open in a new tab, found %d target=_blank sites", n)
	}
	// editing is a double-click on the card rectangle, detected via the
	// click counter (steadier than the native dblclick event) and guarded
	// so links and the edit row are exempt
	if !strings.Contains(off, `ev.detail===2`) || !strings.Contains(off, `closest("a")`) {
		t.Error("portal must trigger the URL edit via ev.detail===2 on the card (skipping link targets)")
	}
	// keyboard: Enter confirms, Escape discards while editing; the card
	// itself is focusable (tabIndex=0) and edits on Enter/F2 via a
	// keydown handler that leaves keys on children native
	if !strings.Contains(off, `key==="Enter"`) || !strings.Contains(off, `key==="Escape"`) {
		t.Error("edit input must map Enter to save and Escape to discard")
	}
	if !strings.Contains(off, `c.tabIndex=0`) || !strings.Contains(off, `ev.target!==c`) {
		t.Error("cards must be focusable and edit on Enter/F2 without hijacking child keys")
	}
	if !strings.Contains(off, `:focus-visible`) {
		t.Error("portal must show a visible focus outline for keyboard users")
	}
	if !strings.Contains(off, `registration_mismatch`) {
		t.Error("portal must surface the ProxMenux registration-mismatch flag (MacRimi/ProxMenux#665)")
	}
	// app cards use the same chip grammar as infra cards: one monitor chip
	// with the full URL to the guest IP — no repeated-name chip
	if !strings.Contains(off, `🖥 <b>'`) {
		t.Error("app cards must render the monitor chip with the full IP URL")
	}
	if strings.Contains(off, `esc(x.name)+'</b></span><span class="chip">`) {
		t.Error("app cards must not repeat the service name next to the monitor icon")
	}
	// the URL may carry ?token= — cross-origin navigation must never carry it
	if !strings.Contains(off, `<meta name="referrer" content="no-referrer">`) {
		t.Error("portal must suppress the Referer header (token in URL)")
	}
}

func TestRoutesPortalRendersFlag(t *testing.T) {
	app := newTestApp(nil)
	app.cfg.ForceHTTPS = true
	_, body := get(t, app.routes(), "/")
	if !strings.Contains(body, "const FORCE_HTTPS=true;") {
		t.Error("portal must render with force flag baked in")
	}
}

func TestDefaultConfigValidAndSane(t *testing.T) {
	c := defaultConfig()
	if err := c.validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	if !c.Static || !c.HTTP {
		t.Errorf("static/http must default on: %+v", c)
	}
	if c.Caddy || c.Avahi || c.Scan {
		t.Errorf("writer flags must default off (CLI contract): %+v", c)
	}
}
