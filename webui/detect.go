package webui

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// DefaultDenyPorts are listening ports that are never web UIs: remote
// shells, mail, DNS, file sharing, databases, brokers and metrics exporters.
// They are skipped before any probe. Extend with --deny-ports; remove an
// entry with --allow-ports.
var DefaultDenyPorts = []int{
	21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 389, 445, 465, 587, 636,
	993, 995, 1883, 2049, 2375, 2376, 3306, 3389, 5353, 5432, 5672, 6379,
	8883, 9100, 11211, 27017,
}

// Listener is one listening socket reported by ss inside the guest.
type Listener struct {
	Proto   string // "tcp" or "udp"
	Port    int
	Bind    string
	Process string
}

// Input is everything Detect needs about one guest.
type Input struct {
	Name      string     // Proxmox guest name
	Hostnames []string   // configured hostname, reverse DNS names
	IPs       []string   // guest IPv4 addresses
	Images    []string   // Docker images running in the guest
	Listeners []Listener // from ss
}

// Config controls detection.
type Config struct {
	Deny    map[int]bool // ports never considered
	NoProbe bool         // skip the HTTP heuristic (table matches still count)
	Prober  Prober       // nil means HTTPProber{}
}

// NewConfig builds a Config from the default denylist plus the user's
// additions and removals.
func NewConfig(extraDeny, allow []int, noProbe bool) Config {
	deny := map[int]bool{}
	for _, p := range DefaultDenyPorts {
		deny[p] = true
	}
	for _, p := range extraDeny {
		deny[p] = true
	}
	for _, p := range allow {
		delete(deny, p)
	}
	return Config{Deny: deny, NoProbe: noProbe}
}

// UI is a port confirmed to serve a web UI. These become tags.
type UI struct {
	Port   int    `json:"port"`
	URL    string `json:"url"`
	Source string `json:"source"` // "community-scripts" or "http-probe"
}

// Candidate is a port that might be a web UI but is not proven. Candidates
// are reported in dry-run output and never tagged.
type Candidate struct {
	Port   int    `json:"port"`
	Reason string `json:"reason"`
}

// Result is the detection outcome for one guest.
type Result struct {
	App        *App        `json:"app,omitempty"`
	UIs        []UI        `json:"web_uis,omitempty"`
	Candidates []Candidate `json:"ui_candidates,omitempty"`
}

// Detect runs the detection layers over one guest's listeners.
func Detect(in Input, cfg Config) Result {
	prober := cfg.Prober
	if prober == nil {
		prober = HTTPProber{}
	}

	// Layer 2 needs the app identity; strongest hint first.
	hints := append([]string{in.Name}, in.Hostnames...)
	hints = append(hints, in.Images...)
	for _, l := range in.Listeners {
		hints = append(hints, l.Process)
	}
	res := Result{App: Identify(hints...)}

	// Layer 1: unique, non-loopback, non-denylisted TCP listeners.
	type target struct {
		port int
		ip   string
	}
	seen := map[int]bool{}
	var targets []target
	for _, l := range in.Listeners {
		if l.Proto != "" && !strings.EqualFold(l.Proto, "tcp") {
			continue
		}
		if l.Port <= 0 || seen[l.Port] || cfg.Deny[l.Port] || IsLoopback(l.Bind) {
			continue
		}
		seen[l.Port] = true
		targets = append(targets, target{l.Port, probeIP(l.Bind, in.IPs)})
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].port < targets[j].port })

	for _, t := range targets {
		var pr ProbeResult
		probed := !cfg.NoProbe && t.ip != ""
		if probed {
			pr = prober.Probe(t.ip, t.port)
		}

		// Layer 2: the identified app's own web-UI port.
		if res.App != nil && t.port == res.App.Port {
			res.UIs = append(res.UIs, UI{Port: t.port, URL: uiURL(t.ip, t.port, pr), Source: "community-scripts"})
			continue
		}

		// Layer 3: HTTP heuristic.
		switch {
		case pr.LooksLikeUI():
			res.UIs = append(res.UIs, UI{Port: t.port, URL: uiURL(t.ip, t.port, pr), Source: "http-probe"})
		case pr.Reached:
			res.Candidates = append(res.Candidates, Candidate{t.port,
				fmt.Sprintf("answers %s %d on %s but not with an HTML page (%s)",
					strings.ToUpper(pr.Scheme), pr.Status, pr.Path, orNone(pr.ContentType))})
		case AppsUsingPort(t.port) > 0 && probed:
			res.Candidates = append(res.Candidates, Candidate{t.port,
				fmt.Sprintf("default web-UI port for %d community-scripts app(s), but no HTTP answer", AppsUsingPort(t.port))})
		case AppsUsingPort(t.port) > 0:
			res.Candidates = append(res.Candidates, Candidate{t.port,
				fmt.Sprintf("default web-UI port for %d community-scripts app(s); not probed", AppsUsingPort(t.port))})
		}
	}
	return res
}

// IsLoopback reports whether a bind address is loopback-only (127.0.0.0/8 or
// ::1), so the service is not reachable from the network. Bind addresses
// may carry an interface suffix such as "127.0.0.53%lo".
func IsLoopback(bind string) bool {
	if i := strings.Index(bind, "%"); i >= 0 {
		bind = bind[:i]
	}
	bind = strings.Trim(bind, "[]")
	if ip := net.ParseIP(bind); ip != nil {
		return ip.IsLoopback()
	}
	return bind == "localhost"
}

// probeIP picks the address to probe: the bind address if it is a specific
// IPv4 address, otherwise the guest's first IP.
func probeIP(bind string, ips []string) string {
	if ip := net.ParseIP(strings.Trim(bind, "[]")); ip != nil && ip.To4() != nil && !ip.IsUnspecified() {
		return ip.String()
	}
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}

func uiURL(ip string, port int, pr ProbeResult) string {
	if ip == "" {
		return ""
	}
	scheme := pr.Scheme
	if scheme == "" {
		scheme = "http"
		switch port {
		case 443, 8006, 8443, 9443:
			scheme = "https"
		}
	}
	return scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(port))
}

func orNone(s string) string {
	if s == "" {
		return "no content type"
	}
	return s
}
