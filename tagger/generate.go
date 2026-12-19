package tagger

import (
	"sort"
	"strconv"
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
		// Tag = port-<n>, confirmed web UIs only (see package webui).
		// Candidates are never tagged. Never a bare number: the IP-Tag
		// helper script treats an all-digit tag as a stale IP and strips it.
		// A UI that a Docker container publishes goes to the guest's notes
		// instead: a Docker host can publish dozens, and tags are for a glance.
		published := DockerPublishedPorts(result)
		for _, ui := range result.WebUI.UIs {
			if !published[ui.Port] {
				set[PortTag(ui.Port)] = true
			}
		}
	}

	if hasCategory(categories, CategoryDocker) {
		// Only the fact that Docker runs here. Container names and images
		// belong in the report and the notes, not in the tag list.
		if result.DockerAvailable {
			set["docker"] = true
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

// PortTag is the tag for a confirmed web UI port: "port-3000".
func PortTag(port int) string { return "port-" + strconv.Itoa(port) }

// DockerPublishedPorts returns the host ports that the guest's Docker
// containers publish. Web UIs on these ports are listed in notes, not tagged.
func DockerPublishedPorts(r scanner.GuestScanResult) map[int]bool {
	out := map[int]bool{}
	for _, c := range r.DockerContainers {
		for _, p := range c.Ports {
			if p.HostPort > 0 {
				out[p.HostPort] = true
			}
		}
	}
	return out
}
