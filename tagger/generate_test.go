package tagger

import (
	"reflect"
	"testing"

	"github.com/richknowles/pct-svcmap/scanner"
	"github.com/richknowles/pct-svcmap/webui"
)

// Port tags are port-<n> for confirmed web UIs only; candidates and
// other listeners never become tags.
func TestPortTagsAreConfirmedUIsOnly(t *testing.T) {
	r := scanner.GuestScanResult{
		GuestType: "lxc",
		Services: []scanner.Service{
			{Protocol: "tcp", Port: 22, BindAddr: "0.0.0.0"},
			{Protocol: "tcp", Port: 8096, BindAddr: "0.0.0.0"},
			{Protocol: "tcp", Port: 8000, BindAddr: "0.0.0.0"},
		},
		WebUI: webui.Result{
			UIs:        []webui.UI{{Port: 8096, Source: "community-scripts"}, {Port: 8089, Source: "http-probe"}},
			Candidates: []webui.Candidate{{Port: 8000, Reason: "json"}},
		},
	}
	got := GenerateTags(r, []TagCategory{CategoryPorts})
	if want := []string{"port-8089", "port-8096"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("port tags = %v, want %v", got, want)
	}
}

// On a Docker host, web UIs that a container publishes go to notes, not tags;
// a UI the guest serves itself is still tagged. Docker adds only "docker".
func TestDockerPublishedUIsAreNotTagged(t *testing.T) {
	r := scanner.GuestScanResult{
		GuestType:       "lxc",
		DockerAvailable: true,
		DockerContainers: []scanner.DockerContainer{
			{Name: "grafana", Image: "grafana/grafana-oss:latest", Ports: []scanner.DockerPort{{HostPort: 3000, ContainerPort: 3000, Protocol: "tcp"}}},
			{Name: "x", Image: "3ea06e4cb95e"},
		},
		WebUI: webui.Result{UIs: []webui.UI{{Port: 3000, Source: "http-probe"}, {Port: 9443, Source: "community-scripts"}}},
	}
	got := GenerateTags(r, []TagCategory{CategoryPorts, CategoryDocker})
	if want := []string{"docker", "port-9443"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tags = %v, want %v", got, want)
	}
}
