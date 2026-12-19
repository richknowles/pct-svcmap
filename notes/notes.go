// Package notes maintains a pct-svcmap block inside a guest's Proxmox notes
// (the description field, which Proxmox renders as Markdown with HTML).
//
// Rules:
//   - pct-svcmap writes only between its own markers. Everything outside
//     them is the user's and is kept byte-for-byte.
//   - A guest without markers gets the block appended; nothing is replaced.
//   - Malformed markers (one without the other, duplicates, reversed) are
//     never guessed at: that guest is refused and left untouched.
//   - Writes carry the config digest and are verified by reading back.
//   - The block's "updated" stamp changes only when its content changes,
//     so a repeat run with nothing new writes nothing.
package notes

import (
	"errors"
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/richknowles/pct-svcmap/proxmox"
	"github.com/richknowles/pct-svcmap/scanner"
	"github.com/richknowles/pct-svcmap/webui"
)

// Markers delimit the managed block. HTML comments render as nothing.
const (
	StartMarker = "<!-- pct-svcmap:start -->"
	EndMarker   = "<!-- pct-svcmap:end -->"
)

// MaxBytes is Proxmox's limit for a guest description.
const MaxBytes = 8192

// Section selects optional content. The core (app name, web UI links,
// community-scripts link, updated stamp) is always included.
type Section string

const (
	SectionLinks   Section = "links" // core only
	SectionAlerts  Section = "alerts"
	SectionDomains Section = "domains"
	SectionAll     Section = "all"
)

// ParseSections parses a comma-separated section list. Unknown values are
// ignored; empty means core only.
func ParseSections(s string) []Section {
	var out []Section
	for _, p := range strings.Split(s, ",") {
		switch Section(strings.TrimSpace(p)) {
		case SectionAll:
			return []Section{SectionAll}
		case SectionLinks, SectionAlerts, SectionDomains:
			out = append(out, Section(strings.TrimSpace(p)))
		}
	}
	return out
}

func has(secs []Section, want Section) bool {
	for _, s := range secs {
		if s == SectionAll || s == want {
			return true
		}
	}
	return false
}

// Build renders the managed block for one guest, markers included, or ""
// when there is nothing worth writing.
//
// The app name comes from the guest name or hostname only, never from a
// container image: a Docker host running many apps is not one app.
func Build(r scanner.GuestScanResult, secs []Section, now time.Time) string {
	app := webui.IdentifyGuest(r.Name, r.Domains...)

	var risky []scanner.Service
	if has(secs, SectionAlerts) {
		for _, s := range r.Services {
			if s.IsRisky {
				risky = append(risky, s)
			}
		}
	}
	showDomains := has(secs, SectionDomains) && len(r.Domains) > 0
	if app == nil && len(r.WebUI.UIs) == 0 && len(risky) == 0 && !showDomains {
		return ""
	}

	title := r.Name
	if app != nil {
		title = app.Name
	}
	esc := html.EscapeString
	const link = "target='_blank' rel='noopener noreferrer' style='text-decoration: none; color: #00617f;'"

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("%s", StartMarker)
	line("<div align='center'>")
	line("<h3 style='margin: 12px 0 6px;'>%s</h3>", esc(title))
	var uis []webui.UI
	for _, ui := range r.WebUI.UIs {
		if ui.URL != "" {
			uis = append(uis, ui)
		}
	}
	if len(uis) <= maxListedUIs {
		for _, ui := range uis {
			line("<p style='margin: 4px 0;'><a href='%s' %s>Web UI · %s</a></p>", esc(ui.URL), link, esc(hostPort(ui.URL)))
		}
	} else {
		// Many UIs (a Docker host): one wrapped line, host shown once.
		host, same := uiHost(uis)
		var parts []string
		for _, ui := range uis {
			text := hostPort(ui.URL)
			if same {
				text = strconv.Itoa(ui.Port)
			}
			parts = append(parts, fmt.Sprintf("<a href='%s' %s>%s</a>", esc(ui.URL), link, esc(text)))
		}
		label := "Web UIs"
		if same {
			label = "Web UIs on " + esc(host)
		}
		line("<p style='margin: 4px 0;'>%s: %s</p>", label, strings.Join(parts, " · "))
	}
	if app != nil {
		line("<p style='margin: 4px 0;'><a href='%s' %s>community-scripts: %s</a></p>", esc(app.URL()), link, esc(app.Slug))
	}
	for _, s := range risky {
		line("<p style='margin: 4px 0; color: #d9534f;'>%s · port %d · %s</p>",
			esc(string(s.RiskLevel)), s.Port, esc(s.RiskReason))
	}
	if showDomains {
		var ds []string
		for _, d := range r.Domains {
			ds = append(ds, "<code>"+esc(d)+"</code>")
		}
		line("<p style='margin: 4px 0;'>%s</p>", strings.Join(ds, " · "))
	}
	line("<sub>pct-svcmap · updated %s</sub>", now.Format("2006-01-02 15:04"))
	line("</div>")
	b.WriteString(EndMarker)
	return b.String()
}

// maxListedUIs is the most web UIs shown one per line; beyond it they are
// listed inline on a single wrapped line.
const maxListedUIs = 4

func hostPort(u string) string {
	return strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
}

// uiHost returns the shared host of all UIs, if they share one.
func uiHost(uis []webui.UI) (string, bool) {
	host := ""
	for i, ui := range uis {
		h := hostPort(ui.URL)
		if j := strings.LastIndex(h, ":"); j >= 0 {
			h = h[:j]
		}
		if i == 0 {
			host = h
		} else if h != host {
			return "", false
		}
	}
	return host, host != ""
}

// ErrMalformed means the existing notes have pct-svcmap markers that do not
// form exactly one well-ordered block.
var ErrMalformed = errors.New("notes have malformed pct-svcmap markers; not touching them")

// split locates the managed block. found is false when there are no
// markers at all.
func split(desc string) (prefix, block, suffix string, found bool, err error) {
	ns, ne := strings.Count(desc, StartMarker), strings.Count(desc, EndMarker)
	if ns == 0 && ne == 0 {
		return desc, "", "", false, nil
	}
	s, e := strings.Index(desc, StartMarker), strings.Index(desc, EndMarker)
	if ns != 1 || ne != 1 || e < s {
		return "", "", "", false, fmt.Errorf("%w (%d start, %d end)", ErrMalformed, ns, ne)
	}
	end := e + len(EndMarker)
	return desc[:s], desc[s:end], desc[end:], true, nil
}

var stampRE = regexp.MustCompile(`pct-svcmap · updated [0-9: -]+`)

// sameContent compares two blocks ignoring the updated stamp.
func sameContent(a, b string) bool {
	return stampRE.ReplaceAllString(a, "") == stampRE.ReplaceAllString(b, "")
}

// Action is what a plan does to one guest's notes.
type Action string

const (
	ActionAppend    Action = "append"    // no block yet: add after user content
	ActionReplace   Action = "replace"   // block content changed
	ActionUnchanged Action = "unchanged" // block already current
	ActionNothing   Action = "nothing"   // nothing worth writing
	ActionRefused   Action = "refused"   // malformed markers or too large
)

// Diff is the plan (and, after Apply, the result) for one guest.
type Diff struct {
	VMID      int
	Name      string
	GuestType string
	Action    Action
	Before    string // full description read from Proxmox
	After     string // full description that is (or would be) written
	Block     string // the new managed block
	Applied   bool
	Err       error
}

// Changes reports whether the plan writes anything.
func (d Diff) Changes() bool { return d.Action == ActionAppend || d.Action == ActionReplace }

// Plan merges block into the existing description.
func Plan(vmid int, name, gtype, existing, block string) Diff {
	d := Diff{VMID: vmid, Name: name, GuestType: gtype, Before: existing, After: existing, Block: block}
	prefix, old, suffix, found, err := split(existing)
	switch {
	case err != nil:
		d.Action, d.Err = ActionRefused, err
		return d
	case block == "":
		d.Action = ActionNothing
		return d
	case found && sameContent(old, block):
		d.Action = ActionUnchanged
		return d
	case found:
		d.Action, d.After = ActionReplace, prefix+block+suffix
	default:
		d.Action, d.After = ActionAppend, existing+separator(existing)+block
	}
	if n := len(d.After); n > MaxBytes {
		d.Action, d.After = ActionRefused, existing
		d.Err = fmt.Errorf("notes would be %d bytes; Proxmox allows %d", n, MaxBytes)
	}
	return d
}

// separator keeps a blank line between user content and an appended block
// without modifying the user's text.
func separator(existing string) string {
	switch {
	case existing == "" || strings.HasSuffix(existing, "\n\n"):
		return ""
	case strings.HasSuffix(existing, "\n"):
		return "\n"
	default:
		return "\n\n"
	}
}

// Store reads and writes a guest's description with its config digest.
// *proxmox.NodeClient implements it.
type Store interface {
	GetGuestNotes(vmid int, gtype proxmox.GuestType) (notes, digest string, err error)
	SetGuestNotes(vmid int, gtype proxmox.GuestType, notes, digest string) error
}

// ErrVerifyFailed means a read-back after writing did not match.
var ErrVerifyFailed = errors.New("notes verification failed after write")

const maxConflictRetries = 3

// Apply re-reads the guest's current notes, plans against them, writes
// guarded by the config digest and verifies by reading back.
func Apply(store Store, vmid int, name string, gtype proxmox.GuestType, block string) (Diff, error) {
	var d Diff
	for attempt := 0; attempt < maxConflictRetries; attempt++ {
		existing, digest, err := store.GetGuestNotes(vmid, gtype)
		if err != nil {
			return Diff{VMID: vmid, Name: name, GuestType: string(gtype)},
				fmt.Errorf("read notes for %s (%d): %w; nothing written", name, vmid, err)
		}
		d = Plan(vmid, name, string(gtype), existing, block)
		if d.Action == ActionRefused {
			return d, fmt.Errorf("%s (%d): %w", name, vmid, d.Err)
		}
		if !d.Changes() {
			return d, nil
		}
		err = store.SetGuestNotes(vmid, gtype, d.After, digest)
		if errors.Is(err, proxmox.ErrConfigModified) {
			continue
		}
		if err != nil {
			return d, fmt.Errorf("write notes for %s (%d): %w", name, vmid, err)
		}
		return verify(store, d)
	}
	return d, fmt.Errorf("write notes for %s (%d): config kept changing; nothing written", name, vmid)
}

// verify checks that the user's content outside the markers survived
// exactly and that the new block is in place. Trailing whitespace at the
// very end is tolerated, since Proxmox stores notes line by line.
func verify(store Store, d Diff) (Diff, error) {
	got, _, err := store.GetGuestNotes(d.VMID, proxmox.GuestType(d.GuestType))
	if err != nil {
		return d, fmt.Errorf("%w: %s (%d): read-back failed: %v", ErrVerifyFailed, d.Name, d.VMID, err)
	}
	wantPre, _, wantSuf, _, _ := split(d.After)
	gotPre, gotBlock, gotSuf, found, err := split(got)
	switch {
	case err != nil || !found:
		return d, fmt.Errorf("%w: %s (%d): block missing after write", ErrVerifyFailed, d.Name, d.VMID)
	case gotPre != wantPre || strings.TrimRight(gotSuf, " \t\r\n") != strings.TrimRight(wantSuf, " \t\r\n"):
		return d, fmt.Errorf("%w: %s (%d): content outside the markers changed; notes before this run were:\n%s",
			ErrVerifyFailed, d.Name, d.VMID, d.Before)
	case gotBlock != d.Block:
		return d, fmt.Errorf("%w: %s (%d): block differs after write", ErrVerifyFailed, d.Name, d.VMID)
	}
	d.Applied = true
	return d, nil
}
