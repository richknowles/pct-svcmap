package notes

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/richknowles/pct-svcmap/proxmox"
	"github.com/richknowles/pct-svcmap/scanner"
	"github.com/richknowles/pct-svcmap/webui"
)

// A community-scripts style description: the user's content we must never
// alter. Trailing spaces and the missing final newline are deliberate.
const userNotes = "<div align='center'>\n  <h2 style='font-size: 24px;'>Jellyfin LXC</h2>  \n</div>\n\nMy own notes: do not touch.  "

var (
	t1 = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	t2 = time.Date(2026, 12, 10, 11, 30, 0, 0, time.UTC)
)

func guest() scanner.GuestScanResult {
	return scanner.GuestScanResult{
		VMID: 105, Name: "jellyfin", GuestType: "lxc",
		WebUI: webui.Result{UIs: []webui.UI{{Port: 8096, URL: "http://10.0.0.50:8096", Source: "community-scripts"}}},
	}
}

func TestBuildCoreContent(t *testing.T) {
	b := Build(guest(), nil, t1)
	for _, want := range []string{
		StartMarker, EndMarker, "Jellyfin Media Server",
		"href='http://10.0.0.50:8096'", "https://community-scripts.org/scripts/jellyfin",
		"pct-svcmap · updated 2026-12-09 10:00",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("block missing %q:\n%s", want, b)
		}
	}
	if strings.Contains(b, "\n\n") {
		t.Errorf("blank line inside block would break the HTML block in Markdown:\n%s", b)
	}
}

// App name comes from guest name or hostname, never from container images.
func TestBuildNeverNamesAppFromImages(t *testing.T) {
	r := scanner.GuestScanResult{
		VMID: 115, Name: "docker", GuestType: "lxc",
		DockerContainers: []scanner.DockerContainer{{Image: "portainer/portainer-ee:latest"}},
		WebUI: webui.Result{
			App: &webui.App{Slug: "portainer", Name: "Portainer", Port: 9443},
			UIs: []webui.UI{{Port: 9443, URL: "https://10.0.0.25:9443"}},
		},
	}
	b := Build(r, nil, t1)
	if strings.Contains(b, "Portainer") || strings.Contains(b, "community-scripts:") {
		t.Fatalf("multi-app host labelled with an image's app:\n%s", b)
	}
	if !strings.Contains(b, "<h3 style='margin: 12px 0 6px;'>docker</h3>") {
		t.Fatalf("expected the guest's own name as title:\n%s", b)
	}
}

func TestBuildNothingToSay(t *testing.T) {
	if b := Build(scanner.GuestScanResult{Name: "plain-box"}, nil, t1); b != "" {
		t.Fatalf("expected no block, got:\n%s", b)
	}
}

func TestBuildEscapesHTML(t *testing.T) {
	r := scanner.GuestScanResult{Name: "x", WebUI: webui.Result{UIs: []webui.UI{{URL: "http://a/'><script>"}}}}
	if b := Build(r, nil, t1); strings.Contains(b, "<script>") {
		t.Fatalf("unescaped value:\n%s", b)
	}
}

func TestPlanAppendKeepsUserContentByteForByte(t *testing.T) {
	block := Build(guest(), nil, t1)
	d := Plan(105, "jellyfin", "lxc", userNotes, block)
	if d.Action != ActionAppend {
		t.Fatalf("action = %s, want append", d.Action)
	}
	if !strings.HasPrefix(d.After, userNotes) {
		t.Fatalf("user content altered:\n%q", d.After)
	}
	if !strings.HasSuffix(d.After, block) {
		t.Fatal("block not appended at the end")
	}
}

func TestPlanReplaceOnlyInsideMarkers(t *testing.T) {
	old := Build(guest(), nil, t1)
	tail := "\n\nNotes the user wrote below the block.\n"
	existing := userNotes + "\n\n" + old + tail

	g := guest()
	g.WebUI.UIs = append(g.WebUI.UIs, webui.UI{Port: 8920, URL: "https://10.0.0.50:8920"})
	d := Plan(105, "jellyfin", "lxc", existing, Build(g, nil, t2))
	if d.Action != ActionReplace {
		t.Fatalf("action = %s, want replace", d.Action)
	}
	if !strings.HasPrefix(d.After, userNotes+"\n\n") || !strings.HasSuffix(d.After, tail) {
		t.Fatalf("content outside markers changed:\n%q", d.After)
	}
	if strings.Count(d.After, StartMarker) != 1 {
		t.Fatal("expected exactly one block")
	}
}

// Second run with the same findings: no write, even though time moved on.
func TestPlanIdempotent(t *testing.T) {
	first := Plan(105, "jellyfin", "lxc", userNotes, Build(guest(), nil, t1))
	second := Plan(105, "jellyfin", "lxc", first.After, Build(guest(), nil, t2))
	if second.Action != ActionUnchanged || second.Changes() || second.After != first.After {
		t.Fatalf("second run: action=%s changes=%v", second.Action, second.Changes())
	}
}

func TestPlanRefusesMalformedMarkers(t *testing.T) {
	block := Build(guest(), nil, t1)
	for name, existing := range map[string]string{
		"start only": userNotes + "\n" + StartMarker + "\nhalf",
		"end only":   EndMarker + "\n" + userNotes,
		"reversed":   EndMarker + "x" + StartMarker,
		"two blocks": block + "\n" + block,
	} {
		d := Plan(1, "g", "lxc", existing, block)
		if d.Action != ActionRefused || !errors.Is(d.Err, ErrMalformed) || d.After != existing {
			t.Errorf("%s: action=%s err=%v", name, d.Action, d.Err)
		}
	}
}

func TestPlanRefusesOversize(t *testing.T) {
	big := strings.Repeat("x", MaxBytes-10)
	d := Plan(1, "g", "lxc", big, Build(guest(), nil, t1))
	if d.Action != ActionRefused || d.After != big {
		t.Fatalf("action=%s", d.Action)
	}
}

func TestPlanNothingLeavesExistingBlock(t *testing.T) {
	existing := userNotes + "\n\n" + Build(guest(), nil, t1)
	d := Plan(1, "g", "lxc", existing, "")
	if d.Action != ActionNothing || d.After != existing {
		t.Fatalf("action=%s", d.Action)
	}
}

// fakeStore behaves like Proxmox for the description field.
type fakeStore struct {
	desc        string
	version     int
	writes      int
	beforeWrite func(*fakeStore)
	mangle      func(string) string
}

func (s *fakeStore) GetGuestNotes(int, proxmox.GuestType) (string, string, error) {
	return s.desc, fmt.Sprint(s.version), nil
}

func (s *fakeStore) SetGuestNotes(_ int, _ proxmox.GuestType, notes, digest string) error {
	if f := s.beforeWrite; f != nil {
		s.beforeWrite = nil
		f(s)
	}
	if digest != fmt.Sprint(s.version) {
		return fmt.Errorf("%w: digest", proxmox.ErrConfigModified)
	}
	if s.mangle != nil {
		notes = s.mangle(notes)
	}
	s.desc, s.version, s.writes = notes, s.version+1, s.writes+1
	return nil
}

func TestApplyAppendVerifiesAndIsIdempotent(t *testing.T) {
	s := &fakeStore{desc: userNotes}
	d, err := Apply(s, 105, "jellyfin", proxmox.GuestTypeLXC, Build(guest(), nil, t1))
	if err != nil || !d.Applied {
		t.Fatalf("first apply: %v %+v", err, d)
	}
	if !strings.HasPrefix(s.desc, userNotes) {
		t.Fatal("user content altered")
	}
	d, err = Apply(s, 105, "jellyfin", proxmox.GuestTypeLXC, Build(guest(), nil, t2))
	if err != nil || d.Changes() || s.writes != 1 {
		t.Fatalf("second apply wrote: writes=%d action=%s err=%v", s.writes, d.Action, err)
	}
}

// The user edits their notes between our read and write: the digest makes
// the write fail, and the retry keeps their edit.
func TestApplyKeepsConcurrentUserEdit(t *testing.T) {
	s := &fakeStore{desc: userNotes}
	s.beforeWrite = func(s *fakeStore) { s.desc += "\nadded meanwhile"; s.version++ }
	if _, err := Apply(s, 105, "jellyfin", proxmox.GuestTypeLXC, Build(guest(), nil, t1)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s.desc, userNotes+"\nadded meanwhile") {
		t.Fatalf("concurrent edit lost:\n%q", s.desc)
	}
}

func TestApplyDetectsOutsideContentChange(t *testing.T) {
	s := &fakeStore{desc: userNotes, mangle: func(n string) string { return strings.Replace(n, "do not touch", "touched", 1) }}
	_, err := Apply(s, 105, "jellyfin", proxmox.GuestTypeLXC, Build(guest(), nil, t1))
	if !errors.Is(err, ErrVerifyFailed) || !strings.Contains(err.Error(), "do not touch") {
		t.Fatalf("err = %v; want ErrVerifyFailed carrying the original notes", err)
	}
}

func TestApplyRefusedWritesNothing(t *testing.T) {
	s := &fakeStore{desc: StartMarker + " broken"}
	if _, err := Apply(s, 1, "g", proxmox.GuestTypeLXC, Build(guest(), nil, t1)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v", err)
	}
	if s.writes != 0 {
		t.Fatal("wrote despite malformed markers")
	}
}

// Decision: many web UIs render inline on one wrapped line, host shown once.
func TestBuildManyUIsInline(t *testing.T) {
	r := scanner.GuestScanResult{Name: "docker"}
	for _, p := range []int{1111, 1990, 3000, 8089, 9443} {
		scheme := "http"
		if p == 9443 {
			scheme = "https"
		}
		r.WebUI.UIs = append(r.WebUI.UIs, webui.UI{Port: p, URL: fmt.Sprintf("%s://10.0.0.25:%d", scheme, p)})
	}
	b := Build(r, nil, t1)
	if strings.Count(b, "<p ") != 1 || !strings.Contains(b, "Web UIs on 10.0.0.25: ") {
		t.Fatalf("expected one inline line:\n%s", b)
	}
	if !strings.Contains(b, "href='https://10.0.0.25:9443'") || !strings.Contains(b, ">8089</a>") {
		t.Fatalf("links missing:\n%s", b)
	}
	// Four or fewer stay one per line.
	r.WebUI.UIs = r.WebUI.UIs[:4]
	if b := Build(r, nil, t1); strings.Count(b, "Web UI · ") != 4 {
		t.Fatalf("expected one line per UI:\n%s", b)
	}
}

// Decision: the guest's own name may match generic app names (the owner
// chose it); images and processes still never name a guest.
func TestBuildGenericNameFromGuestNameOnly(t *testing.T) {
	r := scanner.GuestScanResult{Name: "caddy", WebUI: webui.Result{UIs: []webui.UI{{Port: 9090, URL: "https://10.0.0.5:9090"}}}}
	if b := Build(r, nil, t1); !strings.Contains(b, "community-scripts: caddy") {
		t.Fatalf("caddy guest not named:\n%s", b)
	}
	r = scanner.GuestScanResult{
		Name:             "proxybox",
		DockerContainers: []scanner.DockerContainer{{Image: "caddy:2"}},
		Services:         []scanner.Service{{Port: 80, ProcessName: "caddy"}},
		WebUI:            webui.Result{UIs: []webui.UI{{Port: 80, URL: "http://10.0.0.7:80"}}},
	}
	if b := Build(r, nil, t1); strings.Contains(b, "Caddy") || !strings.Contains(b, ">proxybox</h3>") {
		t.Fatalf("named from image/process:\n%s", b)
	}
}
