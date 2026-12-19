package webui

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTableLoaded(t *testing.T) {
	if n := len(Apps()); n < 500 {
		t.Fatalf("embedded table has %d apps, want hundreds", n)
	}
}

func TestIdentify(t *testing.T) {
	cases := []struct {
		hints []string
		want  string // slug, "" for no match
	}{
		{[]string{"jellyfin"}, "jellyfin"},
		{[]string{"jellyfin-01"}, "jellyfin"},
		{[]string{"Jellyfin2.home.lan"}, "jellyfin"},
		{[]string{"uptime-kuma"}, "uptimekuma"},
		{[]string{"web01", "ghcr.io/louislam/uptime-kuma:1"}, "uptimekuma"},
		{[]string{"plexiq"}, ""},
		// Runtimes and proxies never identify an app on their own.
		{[]string{"box", "node", "nginx", "python3"}, ""},
		// Guest name outranks later hints.
		{[]string{"vaultwarden", "jellyfin"}, "vaultwarden"},
	}
	for _, c := range cases {
		got := Identify(c.hints...)
		slug := ""
		if got != nil {
			slug = got.Slug
		}
		if slug != c.want {
			t.Errorf("Identify(%q) = %q, want %q", c.hints, slug, c.want)
		}
	}
}

// fakeProber answers from a fixed table keyed by port.
type fakeProber struct {
	answers map[int]ProbeResult
	calls   []int
}

func (f *fakeProber) Probe(_ string, port int) ProbeResult {
	f.calls = append(f.calls, port)
	return f.answers[port]
}

var html200 = ProbeResult{Reached: true, Scheme: "http", Path: "/", Status: 200, ContentType: "text/html", HTML: true}

func TestDetectLayers(t *testing.T) {
	p := &fakeProber{answers: map[int]ProbeResult{
		8089: html200, // unknown app, real UI
		9443: {Reached: true, Scheme: "https", Path: "/", Status: 302, ContentType: "text/html; charset=utf-8", HTML: true},
		8000: {Reached: true, Scheme: "http", Path: "/", Status: 404, ContentType: "application/json"},
		// 8096 (jellyfin's port) does not answer: firewalled guest.
	}}
	in := Input{
		Name: "jellyfin",
		IPs:  []string{"10.0.0.50"},
		Listeners: []Listener{
			{"tcp", 8096, "0.0.0.0", "jellyfin"},
			{"tcp", 8089, "*", "splunkd"},
			{"tcp", 9443, "::", "x"},
			{"tcp", 8000, "0.0.0.0", "api"},
			{"tcp", 3000, "0.0.0.0", "?"},        // common web port, no answer
			{"tcp", 22, "0.0.0.0", "sshd"},       // denylisted
			{"tcp", 5432, "0.0.0.0", "postgres"}, // denylisted
			{"tcp", 8080, "127.0.0.1", "admin"},  // loopback
			{"tcp", 7000, "[::1]", "admin6"},     // loopback v6
			{"udp", 8089, "0.0.0.0", "udp"},      // not TCP
			{"tcp", 8089, "::", "dup"},           // duplicate port
		},
	}
	res := Detect(in, Config{Deny: NewConfig(nil, nil, false).Deny, Prober: p})

	if res.App == nil || res.App.Slug != "jellyfin" {
		t.Fatalf("app = %+v, want jellyfin", res.App)
	}
	gotUI := map[int]string{}
	for _, ui := range res.UIs {
		gotUI[ui.Port] = ui.Source
	}
	wantUI := map[int]string{8096: "community-scripts", 8089: "http-probe", 9443: "http-probe"}
	if len(gotUI) != len(wantUI) {
		t.Fatalf("UIs = %+v, want ports %v", res.UIs, wantUI)
	}
	for port, src := range wantUI {
		if gotUI[port] != src {
			t.Errorf("port %d: source %q, want %q", port, gotUI[port], src)
		}
	}
	gotCand := map[int]bool{}
	for _, c := range res.Candidates {
		gotCand[c.Port] = true
	}
	if !gotCand[8000] || !gotCand[3000] || len(gotCand) != 2 {
		t.Errorf("candidates = %+v, want 8000 (JSON answer) and 3000 (no answer)", res.Candidates)
	}
	for _, port := range p.calls {
		if port == 22 || port == 5432 || port == 8080 || port == 7000 {
			t.Errorf("probed excluded port %d", port)
		}
	}
	for _, ui := range res.UIs {
		if ui.Port == 9443 && ui.URL != "https://10.0.0.50:9443" {
			t.Errorf("9443 URL = %q", ui.URL)
		}
	}
}

func TestDetectNoProbeStillUsesTable(t *testing.T) {
	p := &fakeProber{}
	in := Input{Name: "jellyfin", IPs: []string{"10.0.0.50"}, Listeners: []Listener{
		{"tcp", 8096, "0.0.0.0", ""}, {"tcp", 8089, "0.0.0.0", ""},
	}}
	res := Detect(in, Config{Deny: map[int]bool{}, NoProbe: true, Prober: p})
	if len(p.calls) != 0 {
		t.Fatalf("probed with NoProbe set: %v", p.calls)
	}
	if len(res.UIs) != 1 || res.UIs[0].Port != 8096 {
		t.Fatalf("UIs = %+v, want only 8096 from the table", res.UIs)
	}
}

func TestNewConfigDenyAllow(t *testing.T) {
	c := NewConfig([]int{8081}, []int{9100}, false)
	if !c.Deny[22] || !c.Deny[8081] || c.Deny[9100] {
		t.Fatalf("deny = %v", c.Deny)
	}
}

// HTTPProber against real local servers.

func serve(t *testing.T, h http.HandlerFunc) (string, int) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	n, _ := strconv.Atoi(port)
	return host, n
}

func TestHTTPProber(t *testing.T) {
	pr := HTTPProber{Timeout: 2 * time.Second}

	ip, port := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>ui</html>"))
	})
	if r := pr.Probe(ip, port); !r.LooksLikeUI() || r.Scheme != "http" {
		t.Errorf("html server: %+v", r)
	}

	ip, port = serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})
	if r := pr.Probe(ip, port); r.LooksLikeUI() || !r.Reached {
		t.Errorf("json api: %+v", r)
	}

	// Redirect from / to a login page.
	ip, port = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/auth/login", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<!DOCTYPE html><form></form>"))
	})
	if r := pr.Probe(ip, port); !r.LooksLikeUI() {
		t.Errorf("redirect to login: %+v", r)
	}

	// / is JSON but /login is an HTML page.
	ip, port = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<html>login</html>"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	})
	if r := pr.Probe(ip, port); !r.LooksLikeUI() || r.Path != "/login" {
		t.Errorf("/login fallback: %+v", r)
	}

	// Closed port.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if r := pr.Probe("127.0.0.1", closed); r.Reached {
		t.Errorf("closed port reached: %+v", r)
	}
}

func TestIdentifyGuestAllowsGenericGuestNameOnly(t *testing.T) {
	if a := IdentifyGuest("caddy"); a == nil || a.Slug != "caddy" {
		t.Fatalf("IdentifyGuest(caddy) = %+v", a)
	}
	if a := Identify("caddy"); a != nil {
		t.Fatalf("Identify must keep rejecting generic hints, got %+v", a)
	}
	if a := IdentifyGuest("docker", "nginx.lan"); a != nil {
		t.Fatalf("docker/nginx must not name a guest, got %+v", a)
	}
}
