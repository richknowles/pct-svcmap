package tagger

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"
	"regexp"
	"sort"
	"strings"

	"github.com/richknowles/pct-svcmap/scanner"
)

// TagCategory controls which groups of tags are generated.
type TagCategory string

const (
	CategoryType     TagCategory = "type"
	CategoryPorts    TagCategory = "ports"
	CategoryDocker   TagCategory = "docker"
	CategorySecurity TagCategory = "security"
	CategoryNetwork  TagCategory = "network"
	CategoryAll      TagCategory = "all"
)

// ParseCategories parses a comma-separated category string.
// Unknown values are silently ignored; empty or "all" returns []TagCategory{CategoryAll}.
func ParseCategories(s string) []TagCategory {
	s = strings.TrimSpace(s)
	if s == "" || s == "all" {
		return []TagCategory{CategoryAll}
	}
	parts := strings.Split(s, ",")
	var cats []TagCategory
	for _, p := range parts {
		switch TagCategory(strings.TrimSpace(p)) {
		case CategoryType, CategoryPorts, CategoryDocker, CategorySecurity, CategoryNetwork:
			cats = append(cats, TagCategory(strings.TrimSpace(p)))
		case CategoryAll:
			return []TagCategory{CategoryAll}
		}
	}
	if len(cats) == 0 {
		return []TagCategory{CategoryAll}
	}
	return cats
}

func hasCategory(cats []TagCategory, want TagCategory) bool {
	for _, c := range cats {
		if c == CategoryAll || c == want {
			return true
		}
	}
	return false
}

// portTags maps well-known ports to semantic tag names.
var portTags = map[int]string{
	21:    "ftp",
	22:    "ssh",
	23:    "telnet",
	25:    "smtp",
	53:    "dns",
	80:    "http",
	389:   "ldap",
	443:   "https",
	636:   "ldaps",
	3000:  "grafana",
	3306:  "mysql",
	5000:  "registry",
	5432:  "postgres",
	5601:  "kibana",
	6379:  "redis",
	6443:  "k8s-api",
	8080:  "http-alt",
	8443:  "https-alt",
	9090:  "prometheus",
	9200:  "elasticsearch",
	9300:  "elasticsearch",
	27017: "mongodb",
}

// isLoopbackBind reports whether a service bind address is loopback-only
// (127.0.0.0/8 or ::1), meaning the service is not reachable from the network.
// Bind addresses may carry an interface suffix (e.g. "127.0.0.53%lo").
func isLoopbackBind(bind string) bool {
	if idx := strings.Index(bind, "%"); idx >= 0 {
		bind = bind[:idx]
	}
	return bind == "::1" || strings.HasPrefix(bind, "127.")
}

// GenerateTags derives new tags from a GuestScanResult filtered by categories.
// Pass nil or []TagCategory{CategoryAll} to generate all tags.
func GenerateTags(result scanner.GuestScanResult, categories []TagCategory) []string {
	if len(categories) == 0 {
		categories = []TagCategory{CategoryAll}
	}
	set := map[string]bool{}

	if hasCategory(categories, CategoryType) {
		if result.GuestType == "lxc" {
			set["lxc"] = true
		} else {
			set["vm"] = true
		}
		if result.GuestType == "qemu" && !result.AgentAvailable {
			set["no-agent"] = true
		}
	}

	if hasCategory(categories, CategoryPorts) {
		for _, svc := range result.Services {
			// Loopback-only services (e.g. template Postfix on 127.0.0.1:25,
			// systemd-resolved on 127.0.0.53:53) are not network services;
			// tagging them would mislabel the guest.
			if isLoopbackBind(svc.BindAddr) {
				continue
			}
			// Tag only web-UI ports: the ports an operator taps to get
			// into the guest. A port earns its number tag only if it
			// answers HTTP or HTTPS on one of the guest IPs.
			if isUIPort(result.IPs, svc.Port) {
				set[fmt.Sprintf("%d", svc.Port)] = true
			}
		}
	}

	if hasCategory(categories, CategoryDocker) {
		if result.DockerAvailable {
			set["docker"] = true
			for _, tag := range TagsFromDockerContainers(result.DockerContainers) {
				set[tag] = true
			}
		}
	}

	if hasCategory(categories, CategorySecurity) {
		for _, svc := range result.Services {
			if svc.IsRisky {
				set["risky"] = true
				break
			}
		}
	}

	if hasCategory(categories, CategoryNetwork) {
		if len(result.IPs) > 1 {
			set["multi-ip"] = true
		}
	}

	return deduplicateTags(setToSlice(set))
}

// TagsFromDockerContainers extracts image-based tags from container images.
func TagsFromDockerContainers(containers []scanner.DockerContainer) []string {
	set := map[string]bool{}
	for _, c := range containers {
		name := c.Image
		// Strip tag portion (e.g. "nginx:latest" → "nginx")
		if idx := strings.Index(name, ":"); idx >= 0 {
			name = name[:idx]
		}
		// Strip repo prefix (e.g. "library/nginx" → "nginx")
		if idx := strings.LastIndex(name, "/"); idx >= 0 {
			name = name[idx+1:]
		}
		tag := sanitizeTag(name)
		if tag != "" {
			set[tag] = true
		}
	}
	return setToSlice(set)
}

var sanitizeRegexp = regexp.MustCompile(`[^a-z0-9-]`)

// sanitizeTag converts a string to a valid lowercase Proxmox tag.
func sanitizeTag(s string) string {
	s = strings.ToLower(s)
	s = sanitizeRegexp.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func deduplicateTags(tags []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range tags {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

func setToSlice(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}


// isUIPort reports whether ip:port answers HTTP or HTTPS on any of the
// guest IPs. Any HTTP response counts: a web UI, an API, or a redirect
// all mean a browser can get in. TLS certificates are not verified:
// guests commonly serve self-signed certs.
func isUIPort(ips []string, port int) bool {
	for _, ip := range ips {
		if ip == "" || isLoopbackBind(ip) {
			continue
		}
		if probeHTTP(ip, port, false) || probeHTTP(ip, port, true) {
			return true
		}
	}
	return false
}

func probeHTTP(ip string, port int, useTLS bool) bool {
	scheme := "http"
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
	}
	if useTLS {
		scheme = "https"
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(fmt.Sprintf("%s://%s:%d/", scheme, ip, port))
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}
