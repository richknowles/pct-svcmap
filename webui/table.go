// Package webui decides which listening ports on a guest are web UIs.
//
// Detection layers, in order:
//
//  1. Listening TCP ports from ss inside the guest (loopback binds and the
//     port denylist are dropped).
//  2. The community-scripts table: if the guest is identified as a known app
//     and the port is that app's web-UI port, it is a UI.
//  3. HTTP(S) heuristic: a port whose / or /login answers with an HTML page
//     is a UI.
//
// Anything that might be a UI but is not proven (an HTTP answer that is not
// HTML, a common web port that did not answer) is a Candidate: reported in
// dry-run output, never tagged.
package webui

//go:generate go run ../tools/gen-webui-table -o apps.json

import (
	_ "embed"
	"encoding/json"
	"strings"
)

// App is one community-scripts app and its default web-UI port.
type App struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
	Port int    `json:"port"`
}

// URL is the app's community-scripts page.
func (a App) URL() string { return "https://community-scripts.org/scripts/" + a.Slug }

//go:embed apps.json
var appsJSON []byte

var (
	apps     []App
	byKey    map[string]*App // normalised slug or name -> app
	portApps map[int]int     // port -> number of apps using it by default
)

func init() {
	if err := json.Unmarshal(appsJSON, &apps); err != nil {
		panic("webui: bad embedded apps.json: " + err.Error())
	}
	byKey = make(map[string]*App, 2*len(apps))
	portApps = map[int]int{}
	for i := range apps {
		a := &apps[i]
		portApps[a.Port]++
		for _, k := range []string{normalize(a.Slug), normalize(a.Name)} {
			if len(k) >= 3 {
				if _, taken := byKey[k]; !taken {
					byKey[k] = a
				}
			}
		}
	}
}

// Apps returns the embedded table.
func Apps() []App { return apps }

// AppsUsingPort reports how many apps use port as their default web UI.
func AppsUsingPort(port int) int { return portApps[port] }

// genericNames never identify an app on their own: they are runtimes,
// shells and infrastructure that many unrelated apps share.
var genericNames = map[string]bool{
	"node": true, "nodejs": true, "python": true, "python3": true, "java": true,
	"dotnet": true, "php": true, "phpfpm": true, "ruby": true, "bun": true, "deno": true,
	"sshd": true, "systemd": true, "dockerproxy": true, "dockerd": true, "containerd": true,
	"nginx": true, "apache": true, "apache2": true, "httpd": true, "caddy": true,
	"lighttpd": true, "traefik": true, "haproxy": true, "debian": true, "ubuntu": true,
	"alpine": true, "docker": true, "lxc": true, "test": true, "server": true, "app": true,
	"master": true, "init": true, "sh": true, "bash": true,
}

// Identify returns the community-scripts app the hints point to, or nil.
// Hints are tried in order, so pass the strongest first: guest name,
// hostname, Docker images, then process names.
func Identify(hints ...string) *App {
	for _, h := range hints {
		for _, k := range hintKeys(h) {
			if genericNames[k] {
				continue
			}
			if a, ok := byKey[k]; ok {
				return a
			}
		}
	}
	return nil
}

// IdentifyGuest names a guest for display (notes). The guest's own name may
// match any app, including generic names such as caddy or traefik: the
// owner chose that name. Hostnames follow the stricter Identify rules.
// Container images and processes are deliberately not accepted here: a
// Docker host running many apps is not one app.
func IdentifyGuest(name string, hostnames ...string) *App {
	for _, k := range hintKeys(name) {
		if a, ok := byKey[k]; ok {
			return a
		}
	}
	return Identify(hostnames...)
}

// hintKeys derives lookup keys from one hint, most specific first:
// "ghcr.io/louislam/uptime-kuma:1" -> "uptimekuma";
// "jellyfin-01.lan" -> "jellyfin01", "jellyfin".
func hintKeys(h string) []string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return nil
	}
	// Docker image: drop registry/namespace and tag.
	if i := strings.LastIndex(h, "/"); i >= 0 {
		h = h[i+1:]
	}
	if i := strings.Index(h, ":"); i >= 0 {
		h = h[:i]
	}
	// Hostname: drop the domain.
	if i := strings.Index(h, "."); i > 0 {
		h = h[:i]
	}

	var keys []string
	add := func(s string) {
		s = normalize(s)
		if len(s) < 3 {
			return
		}
		for _, k := range keys {
			if k == s {
				return
			}
		}
		keys = append(keys, s)
	}
	add(h)
	add(strings.TrimRight(normalize(h), "0123456789"))
	parts := strings.FieldsFunc(h, func(r rune) bool { return r == '-' || r == '_' || r == ' ' })
	if len(parts) > 2 {
		add(parts[0] + parts[1])
	}
	if len(parts) > 1 {
		add(parts[0])
	}
	return keys
}

// normalize lowercases and keeps only letters and digits.
func normalize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
