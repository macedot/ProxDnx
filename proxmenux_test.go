package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSlugify(t *testing.T) {
	cases := map[string]string{
		"AdGuard Home":   "adguard-home",
		"  --x--  ":      "x",
		"ABC":            "abc",
		"":               "app",
		"!!!":            "app",
		"hällo":          "h-llo", // non-ascii becomes a dash, like any other symbol
		"a.b/c":          "a-b-c",
		"tab\tnewline\n": "tab-newline",
		"Plex Media S":   "plex-media-s",
		"already-slug9":  "already-slug9",
	}
	for in, want := range cases {
		if got := slugify(in); got != want {
			t.Errorf("slugify(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSlugifyAlwaysSafe(t *testing.T) {
	hostile := []string{"} {", "a\nb\nc", "\\", `"quotes"`, "%s%d", " } drop { "}
	for _, in := range hostile {
		got := slugify(in)
		if strings.ContainsAny(got, "{}\\\"\n%") {
			t.Errorf("slugify(%q) leaked hostile chars: %q", in, got)
		}
		if len(got) == 0 {
			t.Errorf("slugify(%q) empty", in)
		}
	}
}

func TestTrunc(t *testing.T) {
	if trunc("  hello  ", 3) != "hel" {
		t.Errorf("long: %q", trunc("  hello  ", 3))
	}
	if trunc("hi", 10) != "hi" {
		t.Errorf("short: %q", trunc("hi", 10))
	}
}

// TestResolveSubnetShellPath covers the `ip` output parsing end to end,
// including the warning notef callbacks.
func TestResolveSubnetShellPath(t *testing.T) {
	notes := []string{}
	sub, err := resolveSubnet("", "lo", func(f string, a ...any) { notes = append(notes, f) })
	if err != nil || sub != nil {
		t.Fatalf("loopback bridge: sub=%v err=%v", sub, err)
	}
	if len(notes) == 0 {
		t.Error("loopback-only bridge must emit a warning note")
	}

	sub, err = resolveSubnet("", "proxdnx-no-such-if", func(f string, a ...any) { notes = append(notes, f) })
	if err != nil || sub != nil {
		t.Fatalf("missing bridge: sub=%v err=%v", sub, err)
	}

	sub, err = resolveSubnet("10.4.2.0/24", "whatever", func(string, ...any) {})
	if err != nil || sub == nil || sub.String() != "10.4.2.0/24" {
		t.Fatalf("explicit CIDR: sub=%v err=%v", sub, err)
	}

	if _, err = resolveSubnet("not-a-cidr", "whatever", func(string, ...any) {}); err == nil {
		t.Error("bad explicit CIDR must error")
	}
}

func TestPickIP(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.4.2.0/24")
	if got := pickIP([]string{"fd00::1", "10.4.2.5", "10.5.0.1"}, subnet); got != "10.4.2.5" {
		t.Errorf("subnet pick: %q", got)
	}
	if got := pickIP([]string{"fd00::1"}, subnet); got != "" {
		t.Errorf("v6 only must be skipped, got %q", got)
	}
	if got := pickIP([]string{"10.4.2.5", "10.4.2.7"}, nil); got != "10.4.2.5" {
		t.Errorf("nil subnet must take first v4, got %q", got)
	}
	if got := pickIP([]string{"garbage", "10.4.2.9"}, subnet); got != "10.4.2.9" {
		t.Errorf("unparseable entries must be ignored, got %q", got)
	}
	if got := pickIP(nil, subnet); got != "" {
		t.Errorf("nil list: %q", got)
	}
}

// TestPickIPFallback: guests with no IP on the host bridge subnet (e.g.
// byparr living only on the gluetun-side bridge) must still be published —
// caddy proxies from the host, which reaches them. Docker bridges, CGNAT
// (tailscale) and link-local ranges must never be picked as fallback.
func TestPickIPFallback(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.4.2.0/24")
	if got := pickIP([]string{"10.77.0.39"}, subnet); got != "10.77.0.39" {
		t.Errorf("other-bridge guest must fall back to its IP, got %q", got)
	}
	if got := pickIP([]string{"172.17.0.5"}, subnet); got != "" {
		t.Errorf("docker-bridge IP must never be picked, got %q", got)
	}
	if got := pickIP([]string{"100.86.231.25"}, subnet); got != "" {
		t.Errorf("CGNAT/tailscale IP must never be picked, got %q", got)
	}
	if got := pickIP([]string{"169.254.9.9"}, subnet); got != "" {
		t.Errorf("link-local must never be picked, got %q", got)
	}
	if got := pickIP([]string{"172.17.0.5", "10.77.1.12"}, subnet); got != "10.77.1.12" {
		t.Errorf("docker entry must be skipped in favor of usable fallback, got %q", got)
	}
	if got := pickIP([]string{"10.77.0.39", "10.4.2.42"}, subnet); got != "10.4.2.42" {
		t.Errorf("subnet match must still win over fallback, got %q", got)
	}
}

// TestProbeRecords: closed ports are KEPT but tagged stale (visibility beats
// deletion), live listeners stay untagged, and order is preserved.
func TestProbeRecords(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	portN, _ := strconv.Atoi(port)

	recs := []Record{
		{Domain: "alive.local", IP: "127.0.0.1", Port: portN},
		{Domain: "dead.local", IP: "127.0.0.1", Port: 1}, // nothing listens on tcp/1
	}
	got := probeRecords(recs, 800*time.Millisecond, 8, func(string, ...any) {})
	if len(got) != 2 {
		t.Fatalf("stale records must be kept, not dropped: %+v", got)
	}
	byDomain := map[string]Record{}
	for _, r := range got {
		byDomain[r.Domain] = r
	}
	if !byDomain["dead.local"].Stale {
		t.Errorf("dead record must be tagged stale: %+v", byDomain["dead.local"])
	}
	if byDomain["alive.local"].Stale {
		t.Errorf("live record must not be stale: %+v", byDomain["alive.local"])
	}
}

func TestIdentityMismatch(t *testing.T) {
	cases := []struct {
		service, title string
		want           bool
	}{
		{"Sonarr", "Sonarr - Login", false},               // containment
		{"qBittorrent", "qBittorrent Web UI", false},      // containment
		{"Cloudflared", "Cloudflare Tunnel WebUI", false}, // token-prefix agreement
		{"AdGuard Home", "Login", false},                  // generic title
		{"Plex", "Unauthorized", false},                   // generic title
		{"FlareSolverr", "FastAPI - Swagger UI", false},   // generic title
		{"Bazarr", "Sonarr", true},                        // the incident
		{"Bazarr", "Login - Sonarr", true},                // incident, auth page
		{"Kept", "", false},                               // no title: no verdict
		{"", "Something", false},                          // no service: no verdict
	}
	for _, tc := range cases {
		if got := identityMismatch(tc.service, tc.title); got != tc.want {
			t.Errorf("identityMismatch(%q, %q) = %v, want %v", tc.service, tc.title, got, tc.want)
		}
	}
}

func TestTitleIdentity(t *testing.T) {
	cases := map[string]string{
		"Login - Sonarr":       "Sonarr",
		"Login - Radarr":       "Radarr",
		"Bazarr":               "Bazarr",
		"Unauthorized":         "",
		"FastAPI - Swagger UI": "", // API-doc page: no identity
		"reclip admin — login": "reclip admin —",
	}
	for in, want := range cases {
		if got := titleIdentity(in); got != want {
			t.Errorf("titleIdentity(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestProbeRecordsIdentity: an HTTP endpoint whose title disagrees with the
// registered name is tagged mismatch with the title as evidence.
func TestProbeRecordsIdentity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>RealApp</title></head><body>up</body></html>"))
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	portN, _ := strconv.Atoi(port)

	recs := []Record{
		{Domain: "a.local", IP: "127.0.0.1", Port: portN, Service: "OtherApp"},
		{Domain: "b.local", IP: "127.0.0.1", Port: portN, Service: "RealApp"},
	}
	got := probeRecords(recs, 800*time.Millisecond, 8, func(string, ...any) {})
	if len(got) != 2 {
		t.Fatalf("all records kept: %+v", got)
	}
	if !got[0].Mismatch || got[0].Title != "RealApp" {
		t.Errorf("mismatched record not tagged with evidence: %+v", got[0])
	}
	if got[1].Mismatch {
		t.Errorf("matching record must not be flagged: %+v", got[1])
	}
}

// TestPublishable: stale records stay on the portal but are excluded from
// caddy/avahi rendering.
func TestPublishable(t *testing.T) {
	if !publishable(Record{Domain: "ok.local"}) {
		t.Error("healthy record must be publishable")
	}
	if publishable(Record{Domain: "dead.local", Stale: true}) {
		t.Error("stale record must not be published")
	}
	if !publishable(Record{Domain: "renamed.local", Mismatch: true}) {
		t.Error("mismatch-only records must stay published (informational)")
	}
}

// TestFetchRecordsStaleTagged: with probing on, a stale catalog watch port
// survives in the API tagged stale (NOT dropped), while a live discovery port
// on the same guest survives untagged — on loopback, deterministically.
func TestFetchRecordsStaleTagged(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, livePort, _ := net.SplitHostPort(ln.Addr().String())

	mux := http.NewServeMux()
	mux.HandleFunc("/api/vms", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"vmid":5,"name":"repurposed","status":"running","type":"lxc","ips":["127.0.0.1"],
			 "app_watches":[{"name":"StaleApp","ports":[{"port":1}]}]}
		]`))
	})
	// discovery finds the actually-listening service
	mux.HandleFunc("/api/vms/5/apps/docker-discovery", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok","candidates":[{"container_name":"RealApp","default_ports":[` + livePort + `]}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// probe runs against 127.0.0.1 so the "live" discovery port is really
	// open and the stale catalog port (tcp/1) is really closed
	cfg := Config{BaseURL: srv.URL, Network: "127.0.0.0/8", Probe: true}
	recs, err := NewClient(cfg).fetchRecords(cfg, func(string, ...any) {})
	if err != nil {
		t.Fatalf("fetchRecords: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("stale record must stay visible: %+v", recs)
	}
	byDomain := map[string]Record{}
	for _, r := range recs {
		byDomain[r.Domain] = r
	}
	if !byDomain["staleapp.local"].Stale {
		t.Errorf("stale watch record must be tagged: %+v", byDomain["staleapp.local"])
	}
	if byDomain["realapp.local"].Stale || byDomain["realapp.local"].Port != mustAtoi(livePort) {
		t.Errorf("live record must survive untagged: %+v", byDomain["realapp.local"])
	}
	// and exactly one of them is publishable
	pub := 0
	for _, r := range recs {
		if publishable(r) {
			pub++
		}
	}
	if pub != 1 {
		t.Errorf("publishable count: %d, want 1", pub)
	}
}

func mustAtoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func TestParseBridgeSubnet(t *testing.T) {
	out := "1: lo    inet 127.0.0.1/8 scope host lo\\\n    valid_lft forever\n2: vmbr0    inet 10.4.2.99/24 scope global vmbr0\n"
	sub := parseBridgeSubnet(out)
	if sub == nil || sub.String() != "10.4.2.0/24" {
		t.Fatalf("parseBridgeSubnet = %v", sub)
	}
	if sub.Contains(net.ParseIP("10.4.2.150")) != true {
		t.Error("guest 10.4.2.150 must be inside")
	}
	if sub.Contains(net.ParseIP("192.168.7.7")) {
		t.Error("192.168.7.7 must be outside")
	}
	if parseBridgeSubnet("only loopback\n1: lo    inet 127.0.0.1/8") != nil {
		t.Error("loopback-only output must yield nil")
	}
	if parseBridgeSubnet("") != nil {
		t.Error("empty output must yield nil")
	}
}

func TestNewClientTrimsBase(t *testing.T) {
	c := NewClient(Config{BaseURL: "http://127.0.0.1:8008/"})
	if c.base != "http://127.0.0.1:8008" {
		t.Errorf("base not trimmed: %q", c.base)
	}
}

// testCA creates a throwaway CA, writes its certificate to a temp file and
// returns the path together with a server certificate for 127.0.0.1 signed
// by it — the shape of a Monitor on HTTPS behind the Proxmox cluster CA.
func testCA(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "proxdnx test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caFile, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

// TestClientCAFile: a Monitor on HTTPS with the Proxmox certificate is not
// signed by a system root. ca_file makes the client trust that CA; without
// it the handshake must still fail, and an unreadable ca_file must fail
// loudly instead of quietly falling back to the system roots.
func TestClientCAFile(t *testing.T) {
	caFile, serverCert := testCA(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}}
	srv.StartTLS()
	defer srv.Close()

	// (the verifier's wording differs per platform: "signed by unknown
	// authority" on Linux, "certificate is not trusted" on macOS)
	if _, _, err := NewClient(Config{BaseURL: srv.URL}).do("GET", "/api/vms", 5*time.Second); err == nil ||
		!strings.Contains(err.Error(), "failed to verify certificate") {
		t.Errorf("without ca_file the private CA must not be trusted, got %v", err)
	}
	b, code, err := NewClient(Config{BaseURL: srv.URL, CAFile: caFile}).do("GET", "/api/vms", 5*time.Second)
	if err != nil || code != 200 || strings.TrimSpace(string(b)) != `{"ok":true}` {
		t.Fatalf("with ca_file: code=%d body=%q err=%v", code, b, err)
	}
	_, _, err = NewClient(Config{BaseURL: srv.URL, CAFile: caFile + ".missing"}).do("GET", "/api/vms", 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "ca_file") {
		t.Errorf("unreadable ca_file must fail every request, got %v", err)
	}
}

// TestLoadCertPool: the bundle is added to the pool it is loaded into — the
// system roots in production — and never replaces what was already trusted.
func TestLoadCertPool(t *testing.T) {
	caFile, serverCert := testCA(t)
	leaf, err := x509.ParseCertificate(serverCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool, err := loadCertPool(caFile)
	if err != nil {
		t.Fatalf("loadCertPool: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Errorf("server certificate must chain to the ca_file bundle: %v", err)
	}

	// a second CA stands in for roots the pool already trusted: both verify
	otherFile, otherServer := testCA(t)
	otherPEM, err := os.ReadFile(otherFile)
	if err != nil {
		t.Fatal(err)
	}
	base := x509.NewCertPool()
	if !base.AppendCertsFromPEM(otherPEM) {
		t.Fatal("second CA not parsed")
	}
	otherLeaf, err := x509.ParseCertificate(otherServer.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool, err = appendCertFile(base, caFile)
	if err != nil {
		t.Fatalf("appendCertFile: %v", err)
	}
	for name, cert := range map[string]*x509.Certificate{
		"the ca_file bundle":            leaf,
		"the roots already in the pool": otherLeaf,
	} {
		if _, err := cert.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
			t.Errorf("%s no longer trusted: %v", name, err)
		}
	}

	// a missing file or one without certificates is an error, never a
	// silently unchanged pool
	if _, err := loadCertPool(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Error("missing ca_file must error")
	}
	junk := filepath.Join(t.TempDir(), "junk.pem")
	if err := os.WriteFile(junk, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCertPool(junk); err == nil || !strings.Contains(err.Error(), "no PEM certificates") {
		t.Errorf("ca_file without certificates must error, got %v", err)
	}
}

// TestRegistrationMismatchFlag: ProxMenux ≥1.2.8.1 flags registrations whose
// machine-id no longer matches the container (legacy restore drift —
// MacRimi/ProxMenux#665). The flag must ride the Record all the way to the
// /api/domains JSON so consumers can distrust it.
func TestRegistrationMismatchFlag(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/vms", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"vmid":5,"name":"sonarr-lxc","status":"running","type":"lxc","ips":["127.0.0.1"],
			 "app_watches":[{"name":"Sonarr","helper_slug":"sonarr","ports":[{"port":8989}],"registration_mismatch":true}]},
			{"vmid":6,"name":"bazarr-lxc","status":"running","type":"lxc","ips":["127.0.0.2"],
			 "app_watches":[{"name":"Bazarr","helper_slug":"bazarr","ports":[{"port":6767}]}]}
		]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cfg := Config{BaseURL: srv.URL, Network: "127.0.0.0/8", Probe: false}
	recs, err := NewClient(cfg).fetchRecords(cfg, func(string, ...any) {})
	if err != nil {
		t.Fatalf("fetchRecords: %v", err)
	}
	var sonarr, bazarr *Record
	for i := range recs {
		switch recs[i].Slug {
		case "sonarr":
			sonarr = &recs[i]
		case "bazarr":
			bazarr = &recs[i]
		}
	}
	if sonarr == nil || bazarr == nil {
		t.Fatalf("missing records: %+v", recs)
	}
	if !sonarr.RegMismatch {
		t.Error("sonarr: registration_mismatch=true must set Record.RegMismatch")
	}
	if bazarr.RegMismatch {
		t.Error("bazarr: flag absent must leave RegMismatch false")
	}
	b, _ := json.Marshal(sonarr)
	if !strings.Contains(string(b), `"registration_mismatch":true`) {
		t.Errorf("Record JSON must expose registration_mismatch, got %s", b)
	}
}

// TestFetchRecords exercises the whole pipeline against a stub monitor API:
// filtering (running + lxc only), subnet matching, port dedup, slug/name
// fallbacks and bearer auth.
func TestFetchRecords(t *testing.T) {
	var gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/vms", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"vmid":5,"name":"sonarr-lxc","status":"running","type":"lxc","ips":["fd00::1","10.4.2.150"],
			 "app_watches":[
			   {"name":"Sonarr","helper_slug":"sonarr","ports":[{"port":8989},{"port":0}]},
			   {"name":"","helper_slug":"prowlarr","ports":[{"port":9696}]},
			   {"name":"Sonarr Dup","ports":[{"port":8989}]}]},
			{"vmid":6,"name":"stopped","status":"stopped","type":"lxc","ips":["10.4.2.151"],
			 "app_watches":[{"name":"X","ports":[{"port":80}]}]},
			{"vmid":7,"name":"vm-thing","status":"running","type":"qemu","ips":["10.4.2.152"],
			 "app_watches":[{"name":"Nope","ports":[{"port":80}]}]},
			{"vmid":8,"name":"outside","status":"running","type":"lxc","ips":["192.168.7.7"],
			 "app_watches":[{"name":"Out","ports":[{"port":8080}]}]}
		]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// probe-off: exercises filtering (running + lxc + subnet preference),
	// dedup, slug/name fallback and bearer auth deterministically. Out of
	// subnet 192.168.7.7 now survives picking via the fallback (probe would
	// prune it if unreachable — covered in TestFetchRecordsProbePrunes).
	cfg := Config{BaseURL: srv.URL, Token: "tok", Network: "10.4.2.0/24", Probe: false}
	c := NewClient(cfg)
	recs, err := c.fetchRecords(cfg, func(string, ...any) {})
	if err != nil {
		t.Fatalf("fetchRecords: %v", err)
	}
	if gotAuth != "Bearer tok" {
		t.Errorf("auth header: %q", gotAuth)
	}

	type key struct {
		domain, ip string
		port       int
	}
	want := map[key]bool{
		{"sonarr.local", "10.4.2.150", 8989}:   true,
		{"prowlarr.local", "10.4.2.150", 9696}: true,
		{"out.local", "192.168.7.7", 8080}:     true,
	}
	if len(recs) != len(want) {
		t.Fatalf("want %d records, got %d: %+v", len(want), len(recs), recs)
	}
	for _, r := range recs {
		if !want[key{r.Domain, r.IP, r.Port}] {
			t.Errorf("unexpected record %+v", r)
		}
		if r.Service == "" || r.Name == "" {
			t.Errorf("record missing metadata: %+v", r)
		}
	}
	if recs[0].Domain > recs[len(recs)-1].Domain {
		t.Error("records not sorted by domain")
	}
	// name "" must fall back to helper_slug
	for _, r := range recs {
		if r.Domain == "prowlarr.local" && r.Service != "prowlarr" {
			t.Errorf("empty watch name should fall back to slug: %+v", r)
		}
	}
}

// TestFetchRecordsProbePrunes: with probing on, the stale catalog port
// (tcp/1, always refused) stays in the API tagged stale while the actually-
// listening discovery port survives untagged — loopback, deterministic.
func TestFetchRecordsProbePrunes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, livePort, _ := net.SplitHostPort(ln.Addr().String())

	mux := http.NewServeMux()
	mux.HandleFunc("/api/vms", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"vmid":5,"name":"guest","status":"running","type":"lxc","ips":["127.0.0.1"],
			 "app_watches":[{"name":"App","ports":[{"port":1},{"port":` + livePort + `}]}]}
		]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := Config{BaseURL: srv.URL, Network: "127.0.0.0/8", Probe: true}
	recs, err := NewClient(cfg).fetchRecords(cfg, func(string, ...any) {})
	if err != nil {
		t.Fatalf("fetchRecords: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("both records must stay visible: %+v", recs)
	}
	staleN, liveN := 0, 0
	for _, r := range recs {
		if r.Stale && r.Port == 1 {
			staleN++
		}
		if !r.Stale && r.Port == ln.Addr().(*net.TCPAddr).Port {
			liveN++
		}
	}
	if staleN != 1 || liveN != 1 {
		t.Fatalf("want 1 stale + 1 live, got %+v", recs)
	}
}

// TestFetchRecordsDiscoveryMerge: catalog ports merge with docker discovery.
func TestFetchRecordsDiscoveryMerge(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/vms", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"vmid":9,"name":"media","status":"running","type":"lxc","ips":["10.4.2.160"]}
		]`))
	})
	mux.HandleFunc("/api/vms/9/apps/docker-discovery", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("scan=false must GET, got %s", r.Method)
		}
		_, _ = w.Write([]byte(`{"status":"ok","candidates":[{"container_name":"plex","default_ports":[32400,32400]}]}`))
	})
	// /api/vms/9/apps/native-discovery intentionally 404s — must be skipped

	srv := httptest.NewServer(mux)
	defer srv.Close()
	cfg := Config{BaseURL: srv.URL, Network: "10.4.2.0/24"}
	recs, err := NewClient(cfg).fetchRecords(cfg, func(string, ...any) {})
	if err != nil {
		t.Fatalf("fetchRecords: %v", err)
	}
	if len(recs) != 1 || recs[0].Domain != "plex.local" || recs[0].Port != 32400 {
		t.Fatalf("discovery merge wrong: %+v", recs)
	}
}

func TestFetchRecordsErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv.Close()
	cfg := Config{BaseURL: srv.URL}
	if _, err := NewClient(cfg).fetchRecords(cfg, func(string, ...any) {}); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("500 must surface as error: %v", err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer bad.Close()
	cfg2 := Config{BaseURL: bad.URL}
	if _, err := NewClient(cfg2).fetchRecords(cfg2, func(string, ...any) {}); err == nil {
		t.Error("bad JSON must error")
	}
}

func TestEnsureToken(t *testing.T) {
	// no credentials: no-op
	c := NewClient(Config{BaseURL: "http://127.0.0.1:1"})
	if err := c.ensureToken(); err != nil {
		t.Fatalf("no creds must be a no-op: %v", err)
	}
	// existing token: no-op
	c = NewClient(Config{BaseURL: "http://127.0.0.1:1", Token: "preset"})
	if err := c.ensureToken(); err != nil {
		t.Fatalf("preset token must be a no-op: %v", err)
	}

	newLoginSrv := func(handler http.HandlerFunc) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/auth/login", handler)
		return httptest.NewServer(mux)
	}

	// success (with totp)
	var payload map[string]any
	srv := newLoginSrv(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&payload)
		_, _ = w.Write([]byte(`{"success":true,"token":"T1"}`))
	})
	defer srv.Close()
	c = NewClient(Config{BaseURL: srv.URL, User: "u", Password: "p", TOTP: "000000"})
	if err := c.ensureToken(); err != nil {
		t.Fatalf("login: %v", err)
	}
	if c.token != "T1" {
		t.Errorf("token not stored: %q", c.token)
	}
	if payload["username"] != "u" || payload["password"] != "p" || payload["totp_token"] != "000000" {
		t.Errorf("login payload wrong: %v", payload)
	}

	// requires totp
	srv2 := newLoginSrv(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"success":false,"requires_totp":true}`))
	})
	defer srv2.Close()
	c = NewClient(Config{BaseURL: srv2.URL, User: "u", Password: "p"})
	err := c.ensureToken()
	if err == nil || !strings.Contains(err.Error(), "2FA") {
		t.Errorf("requires_totp must surface: %v", err)
	}

	// plain failure
	srv3 := newLoginSrv(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"success":false,"message":"bad creds"}`))
	})
	defer srv3.Close()
	c = NewClient(Config{BaseURL: srv3.URL, User: "u", Password: "p"})
	err = c.ensureToken()
	if err == nil || !strings.Contains(err.Error(), "bad creds") {
		t.Errorf("login failure must surface message: %v", err)
	}
}

// TestDoLimitsBody ensures oversized responses cannot balloon memory.
func TestDoLimitsBody(t *testing.T) {
	big := make([]byte, 9<<20) // 9 MiB > the 8 MiB cap
	for i := range big {
		big[i] = 'a'
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(big)
	}))
	defer srv.Close()
	c := NewClient(Config{BaseURL: srv.URL})
	b, code, err := c.do("GET", "/big", 5_000_000_000)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if code != 200 {
		t.Errorf("code %d", code)
	}
	if len(b) > 8<<20 {
		t.Errorf("body not capped: %d bytes", len(b))
	}
}

// TestIdentifyTitleBlocksInternalRedirect: a guest answering its identity
// probe with a 302 must not be able to aim the daemon at the PVE host's own
// loopback pages (monitor API, pveproxy) — httptest binds loopback, so any
// redirect target in this test IS a loopback address and must be refused.
func TestIdentifyTitleBlocksInternalRedirect(t *testing.T) {
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><title>SecretInternal</title></html>"))
	}))
	defer inner.Close()
	outer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inner.URL+"/admin", http.StatusFound)
	}))
	defer outer.Close()

	if got := identifyTitle(strings.TrimPrefix(outer.URL, "http://")); got != "" {
		t.Errorf("redirect to loopback must be blocked, got title %q", got)
	}
	// sanity: a plain fetch (no redirect) still extracts the title
	if got := identifyTitle(strings.TrimPrefix(inner.URL, "http://")); got != "SecretInternal" {
		t.Errorf("plain title fetch broken: %q", got)
	}
}

func TestRefuseInternalRedirect(t *testing.T) {
	mustURL := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	allowed := []string{
		"http://10.4.2.150:8989/",       // LAN guest (normal redirect within the guest)
		"https://sonarr.example/login/", // hostname: cannot be judged safely, allowed
	}
	blocked := []string{
		"http://127.0.0.1:8008/api/vms",            // monitor API on the host itself
		"http://127.0.0.1:8006/",                   // pveproxy
		"http://[::1]/",                            // IPv6 loopback
		"http://0.0.0.0/",                          // unspecified
		"http://169.254.169.254/latest/meta-data/", // cloud metadata
		"ftp://10.4.2.5/x",                         // non-http scheme
	}
	for _, s := range allowed {
		if err := refuseInternalRedirect(mustURL(s)); err != nil {
			t.Errorf("%s must be allowed: %v", s, err)
		}
	}
	for _, s := range blocked {
		if err := refuseInternalRedirect(mustURL(s)); err == nil {
			t.Errorf("%s must be blocked", s)
		}
	}
}

// TestAuthorizedReLogin: the monitor invalidates sessions on restart — a
// 401 against a login-issued token must transparently re-login once and
// succeed; a config-provided (static) token must NOT loop.
func TestAuthorizedReLogin(t *testing.T) {
	logins := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		logins++
		_, _ = w.Write([]byte(fmt.Sprintf(`{"success":true,"token":"T%d"}`, logins)))
	})
	mux.HandleFunc("/api/vms", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer T1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"session expired"}`))
			return
		}
		_, _ = w.Write([]byte(`[{"vmid":1,"name":"app","status":"running","type":"lxc","ips":["127.0.0.1"],"app_watches":[{"name":"App","ports":[{"port":8080}]}]}]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := NewClient(Config{BaseURL: srv.URL, User: "u", Password: "p"})
	var guests []Guest
	if err := c.getJSON("/api/vms", &guests, 5*time.Second); err != nil {
		t.Fatalf("stale token must self-heal via re-login: %v", err)
	}
	if logins != 2 {
		t.Errorf("logins = %d, want 2 (initial + re-login)", logins)
	}
	if len(guests) != 1 {
		t.Errorf("guests = %d, want 1", len(guests))
	}

	// static token: a 401 surfaces instead of retrying forever
	c2 := NewClient(Config{BaseURL: srv.URL, Token: "T1"})
	var again []Guest
	err := c2.getJSON("/api/vms", &again, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("static-token 401 must surface: %v", err)
	}
	if logins != 2 {
		t.Errorf("static token must not trigger logins: %d", logins)
	}
}
