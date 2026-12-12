package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// TestDropReserved: slugs colliding with static-infrastructure names must be
// dropped before rendering — a duplicate site address would fail `caddy
// validate` and take every app's publication down with it.
func TestDropReserved(t *testing.T) {
	host := hostLabel()
	sites := map[string]Record{
		"immich": {Service: "Immich", IP: "10.0.0.5", Port: 2283},
		"menux":  {Service: "Menux", IP: "10.0.0.6", Port: 80},
		host:     {Service: "Twin", IP: "10.0.0.7", Port: 80},
		"sonarr": {Service: "Sonarr", IP: "10.0.0.8", Port: 8989},
	}
	dropped := dropReserved(sites, Config{Static: true})
	want := []string{"menux", host}
	sort.Strings(want)
	if fmt.Sprint(dropped) != fmt.Sprint(want) {
		t.Fatalf("dropped = %v, want %v", dropped, want)
	}
	if _, ok := sites["menux"]; ok {
		t.Error("menux must be dropped")
	}
	if _, ok := sites[host]; ok {
		t.Error("host-label slug must be dropped")
	}
	if _, ok := sites["immich"]; !ok {
		t.Error("immich must survive")
	}
	if _, ok := sites["sonarr"]; !ok {
		t.Error("sonarr must survive")
	}
	// static off: no static names are rendered, nothing is reserved
	sites2 := map[string]Record{"menux": {Service: "Menux", IP: "10.0.0.6", Port: 80}}
	if d := dropReserved(sites2, Config{Static: false}); d != nil {
		t.Errorf("static off must reserve nothing, dropped %v", d)
	}
}

func TestDedupeSites(t *testing.T) {
	recs := []Record{
		{Domain: "a.local", Service: "App", IP: "10.0.0.1", Port: 80},
		{Domain: "b.local", Service: "App", IP: "10.0.0.2", Port: 81}, // slug collision -> app-2
		{Domain: "c.local", Service: "App", IP: "10.0.0.3", Port: 82}, // -> app-3
		{Domain: "d.local", Service: "Other", IP: "10.0.0.4", Port: 83},
	}
	sites := dedupeSites(recs)
	if len(sites) != 4 {
		t.Fatalf("want 4 sites, got %d: %v", len(sites), sites)
	}
	if sites["app"].IP != "10.0.0.1" {
		t.Errorf("first record must win the base slug: %v", sites["app"])
	}
	if sites["app-2"].IP != "10.0.0.2" || sites["app-3"].IP != "10.0.0.3" {
		t.Errorf("collision suffixes wrong: %v %v", sites["app-2"], sites["app-3"])
	}
	if sites["other"].Port != 83 {
		t.Errorf("plain slug missing: %v", sites["other"])
	}
}

func TestSanitizeHost(t *testing.T) {
	cases := map[string]string{
		"horus":             "horus",
		"horus.example.com": "horus", // first dot-label only
		"My-Host!":          "my-host",
		"  spaced  ":        "spaced",
		"--x--":             "x",
		"höst.local":        "hst", // dot-label cut first, non-ascii dropped
		"...":               "proxdnx",
		"":                  "proxdnx",
	}
	for in, want := range cases {
		if got := sanitizeHost(in); got != want {
			t.Errorf("sanitizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHostLabelNeverEmpty(t *testing.T) {
	if hostLabel() == "" {
		t.Fatal("hostLabel must never be empty")
	}
}

func TestStaticRoutes(t *testing.T) {
	cfg := Config{BaseURL: "http://127.0.0.1:8008", APIAddr: "127.0.0.1:9973"}
	routes := staticRoutes("horus", "10.4.2.99", cfg)
	if len(routes) != 3 {
		t.Fatalf("want 3 static routes, got %d", len(routes))
	}
	pve, menux, portal := routes[0], routes[1], routes[2]
	if pve.Label != "Proxmox VE" || len(pve.Names) != 1 || pve.Names[0] != "horus.local" {
		t.Errorf("pve route wrong: %+v", pve)
	}
	if pve.Upstream != "https://10.4.2.99:8006" || !pve.Secure {
		t.Errorf("pve upstream wrong: %+v", pve)
	}
	if menux.Upstream != "http://10.4.2.99:8008" {
		t.Errorf("menux upstream wrong: %+v", menux)
	}
	// the dashboard lists itself like any static entry, flagged so the
	// caddy/avahi renderers skip it (both render the portal themselves)
	if portal.Label != "ProxDnx" || !portal.Portal || len(portal.Names) != 1 || portal.Names[0] != "apps.horus.local" {
		t.Errorf("portal route wrong: %+v", portal)
	}
	if portal.Upstream != "http://127.0.0.1:9973" {
		t.Errorf("portal upstream wrong: %+v", portal)
	}
	// no LAN IP: loopback fallback
	fb := staticRoutes("horus", "", cfg)
	if fb[0].Upstream != "https://127.0.0.1:8006" || fb[1].Upstream != "http://127.0.0.1:8008" {
		t.Errorf("fallback upstreams wrong: %+v", fb)
	}
	wantNames := []string{"menux.local", "proxmenux.local", "menux.horus.local"}
	if len(menux.Names) != 3 {
		t.Fatalf("menux names: %+v", menux)
	}
	for i, n := range wantNames {
		if menux.Names[i] != n {
			t.Errorf("menux name %d: got %q want %q", i, menux.Names[i], n)
		}
	}
	if menux.Upstream != "http://10.4.2.99:8008" || menux.Secure {
		t.Errorf("menux upstream wrong: %+v", menux)
	}
}

// TestRenderCaddyfileGolden pins the exact bytes. The renderer must stay
// byte-stable (no timestamps) so running hosts never churn their Caddyfile.
func TestRenderCaddyfileGolden(t *testing.T) {
	sites := map[string]Record{
		"immich": {Domain: "immich.local", Service: "Immich", Name: "immich", IP: "10.0.0.5", Port: 2283},
	}
	cfg := Config{BaseURL: "http://127.0.0.1:8008", APIAddr: "127.0.0.1:9973", HTTP: true, Static: true}
	want := `# managed by ProxDnx (ProxDnx)
# 1 apps + portal + static entries

{
    local_certs
}

https://immich.local {
    reverse_proxy 10.0.0.5:2283
}

http://immich.local {
    reverse_proxy 10.0.0.5:2283
}

https://horus.local {
    reverse_proxy https://127.0.0.1:8006 {
        transport http {
            tls_insecure_skip_verify
        }
    }
}

http://horus.local {
    reverse_proxy https://127.0.0.1:8006 {
        transport http {
            tls_insecure_skip_verify
        }
    }
}

https://menux.local, https://proxmenux.local, https://menux.horus.local {
    reverse_proxy http://127.0.0.1:8008
}

http://menux.local, http://proxmenux.local, http://menux.horus.local {
    reverse_proxy http://127.0.0.1:8008
}

https://apps.horus.local {
    reverse_proxy 127.0.0.1:9973
}

http://apps.horus.local {
    reverse_proxy 127.0.0.1:9973
}
`
	got := renderCaddyfile(sites, cfg, "horus", "")
	if got != want {
		t.Fatalf("render mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	if renderCaddyfile(sites, cfg, "horus", "") != got {
		t.Error("renderer is not deterministic")
	}
}

func TestRenderCaddyfileVariants(t *testing.T) {
	sites := map[string]Record{
		"immich": {Domain: "immich.local", Service: "Immich", IP: "10.0.0.5", Port: 2283},
	}
	base := Config{BaseURL: "http://127.0.0.1:8008", APIAddr: "127.0.0.1:9973", HTTP: true, Static: true}

	noStatic := base
	noStatic.Static = false
	got := renderCaddyfile(sites, noStatic, "horus", "")
	if strings.Contains(got, "menux") || strings.Contains(got, "static") {
		t.Error("static disabled must drop every static block")
	}
	if strings.Contains(got, "https://horus.local") {
		t.Error("with static off, <host>.local must not be served at all")
	}
	if !strings.Contains(got, "https://apps.horus.local") {
		t.Error("portal must stay on apps.<host>.local")
	}
	if !strings.Contains(got, "# 1 apps + portal\n") {
		t.Errorf("header must not claim static entries: %q", strings.SplitN(got, "\n", 2)[0])
	}

	noHTTP := base
	noHTTP.HTTP = false
	got = renderCaddyfile(sites, noHTTP, "horus", "")
	if strings.Contains(got, "\nhttp://") {
		t.Error("http=false must render no plain-http twins")
	}
}

// TestRenderCaddyfileInjectionProof: app names come from ProxMenux (external
// data). Slugify must reduce anything hostile to a plain label so no Caddy
// directive can ever be smuggled through a service name.
func TestRenderCaddyfileInjectionProof(t *testing.T) {
	hostile := []string{
		`Evil } ; drop table`,
		"line1\nline2",
		`"} local /etc/passwd"`,
		"{{bad}}",
		"sp ace",
	}
	for _, name := range hostile {
		sites := map[string]Record{
			"x": {Domain: "x.local", Service: name, IP: "10.0.0.5", Port: 80},
		}
		got := renderCaddyfile(sites, Config{Static: false, APIAddr: "127.0.0.1:9973"}, "horus", "")
		if strings.Contains(got, name) {
			t.Errorf("hostile service name leaked into Caddyfile: %q", name)
		}
		if strings.Contains(got, "\n\n\n") {
			t.Errorf("name %q produced broken structure", name)
		}
		// every site label must be a clean <slug>.local — the portal line
		// legitimately carries two hosts (apps.local, apps.<host>.local),
		// so check each comma-separated address
		for _, line := range strings.Split(got, "\n") {
			for _, addr := range strings.Split(strings.TrimSuffix(line, " {"), ", ") {
				if !strings.HasPrefix(addr, "https://") || !strings.HasSuffix(line, " {") {
					continue
				}
				label := strings.TrimSuffix(strings.TrimPrefix(addr, "https://"), "")
				label = strings.TrimSuffix(label, ".local")
				for _, part := range strings.Split(label, ".") {
					if part == "" || strings.ContainsAny(part, "} {\";") {
						t.Errorf("unclean label from %q: %q", name, addr)
					}
				}
			}
		}
	}
}

func TestRenderAliases(t *testing.T) {
	sites := map[string]Record{
		"plex":   {Domain: "plex.local", Service: "Plex", IP: "10.0.0.6", Port: 32400},
		"immich": {Domain: "immich.local", Service: "Immich", IP: "10.0.0.5", Port: 2283},
	}
	cfg := Config{BaseURL: "http://127.0.0.1:8008", Static: true}
	got := renderAliases(sites, cfg, "10.4.2.99", "horus")
	want := `# managed by ProxDnx (ProxDnx)
# all aliases point at the host so caddy can route by Host header
immich.local 10.4.2.99
plex.local 10.4.2.99
apps.horus.local 10.4.2.99
menux.local 10.4.2.99
proxmenux.local 10.4.2.99
menux.horus.local 10.4.2.99
`
	if got != want {
		t.Fatalf("aliases mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	for _, line := range strings.Split(got, "\n") {
		if line == "horus.local 10.4.2.99" {
			t.Error("bare <host>.local must never be published (avahi conflict rename)")
		}
	}
	if n := countAliases(got); n != 6 {
		t.Errorf("countAliases = %d, want 6", n)
	}

	off := renderAliases(sites, Config{Static: false}, "10.4.2.99", "horus")
	if strings.Contains(off, "menux") {
		t.Error("static off must drop static aliases")
	}
	if countAliases(off) != 3 {
		t.Errorf("static off: aliases = %d, want 3", countAliases(off))
	}
}

func TestFirstIPv4(t *testing.T) {
	out := "2: vmbr0    inet 10.4.2.99/24 scope global\n2: vmbr0    inet 10.4.2.99/24\n3: lo    inet 127.0.0.1/8 scope host\n4: vmbr0    inet6 fe80::1/64"
	if got := firstIPv4(out); got != "10.4.2.99" {
		t.Errorf("firstIPv4 = %q", got)
	}
	if got := firstIPv4("2: lo    inet 127.0.0.1/8\n"); got != "" {
		t.Errorf("loopback-only output must yield \"\", got %q", got)
	}
	// previously accepted junk addresses; must now be ParseIP-strict
	if got := firstIPv4("2: eth0    inet 999.1.1.1/24 scope global\n"); got != "" {
		t.Errorf("junk IPv4 must be rejected, got %q", got)
	}
	if got := firstIPv4("nothing here"); got != "" {
		t.Errorf("garbage must yield \"\", got %q", got)
	}
}

// TestHostIPLive exercises the real `ip` integration: loopback must never be
// published, missing interfaces must yield "".
func TestHostIPLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs the Linux `ip` command")
	}
	if got := hostIP("lo"); got != "" {
		t.Errorf("loopback must never be picked, got %q", got)
	}
	if got := hostIP("proxdnx-no-such-if"); got != "" {
		t.Errorf("missing iface must yield \"\", got %q", got)
	}
}

// TestHasManagedMarker: regression for the backup storm — the Caddyfile
// marker is mixed-case ("managed by ProxDnx"), the legacy python/avahi
// markers were all-lowercase ("managed by proxdns"). Detection must match
// both flavors; a case-sensitive contains re-backed-up our own managed
// Caddyfile every single cycle for days.
func TestHasManagedMarker(t *testing.T) {
	for _, content := range []string{
		"# managed by ProxDnx (ProxDnx)\nhttps://x.local {}",
		"<!-- managed by proxdnx (ProxDnx) -->",
		"# managed by proxdns",
	} {
		if !hasManagedMarker(content) {
			t.Errorf("marker not detected in %q", content)
		}
	}
	for _, content := range []string{
		"# a normal caddyfile",
		"managed by someone else entirely",
		"",
	} {
		if hasManagedMarker(content) {
			t.Errorf("false positive on %q", content)
		}
	}
}

// TestHasManagedMarkerSelfDetect: the exact strings our writers emit must
// always be self-detected, or every cycle would back up its own files.
func TestHasManagedMarkerSelfDetect(t *testing.T) {
	if !hasManagedMarker(fmt.Sprintf("# %s (ProxDnx)\n", managedBy)) {
		t.Error("our own caddyfile header must be detected")
	}
	if !hasManagedMarker(fmt.Sprintf(avahiTemplate, "X", 1)) {
		t.Error("our own avahi service file must be detected")
	}
}

func TestWriteIfChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file.conf")

	wrote, err := writeIfChanged(path, "one", 0o644)
	if err != nil || !wrote {
		t.Fatalf("first write: wrote=%v err=%v", wrote, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("perms: %v err=%v", fi.Mode().Perm(), err)
	}

	wrote, err = writeIfChanged(path, "one", 0o644)
	if err != nil || wrote {
		t.Fatalf("unchanged write must be skipped: wrote=%v err=%v", wrote, err)
	}

	wrote, err = writeIfChanged(path, "two", 0o600)
	if err != nil || !wrote {
		t.Fatalf("changed write: wrote=%v err=%v", wrote, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("perms not updated: %v", fi.Mode().Perm())
	}
	if body, _ := os.ReadFile(path); string(body) != "two" {
		t.Errorf("content: %q", body)
	}

	// no stray temp files left behind
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-proxdnx") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}

	// nested missing dir must fail cleanly, not create it
	if _, err := writeIfChanged(filepath.Join(dir, "no", "such", "f"), "x", 0o644); err == nil {
		t.Error("missing dir: expected error")
	}
}

func TestXMLesc(t *testing.T) {
	got := xmlEsc.Replace(`<a href="x">'&`)
	want := "&lt;a href=&quot;x&quot;&gt;&#39;&amp;"
	if got != want {
		t.Errorf("xmlEsc = %q, want %q", got, want)
	}
}

// TestPublisherScriptValidated guards the defense-in-depth filter that keeps
// avahi-publish away from names/IPs it should never see, even if the root-owned
// aliases file were tampered with.
func TestPublisherScriptValidated(t *testing.T) {
	for _, needle := range []string{`*[!a-z0-9.-]*`, `*[!0-9.]*`, `avahi-publish -a -R`} {
		if !strings.Contains(publisherBinSrc, needle) {
			t.Errorf("publisher script missing %q", needle)
		}
	}
}
