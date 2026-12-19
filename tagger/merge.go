package tagger

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/richknowles/pct-svcmap/proxmox"
)

// Tag writes are additive only. Proxmox replaces the tags field wholesale on
// every config write, so the string written must contain every tag the guest
// already has. Three rules keep that true:
//
//  1. "Existing" is read from the guest's own config immediately before the
//     write, never from the guest list captured at scan start (which can be
//     minutes old and misses edits made during the scan).
//  2. Existing tags are kept byte-for-byte, in their original order; new tags
//     are appended. Nothing is lowercased, re-sorted or deduplicated.
//  3. The write carries the config digest, so Proxmox refuses it if anything
//     changed the config after the read; the merge is then redone.
//
// After writing, the tags are read back and every pre-existing tag must
// still be there.

// ErrWouldRemove is returned when a plan would drop an existing tag. A
// correct merge can never produce this; it is a tripwire for regressions.
var ErrWouldRemove = errors.New("refusing to write: tag change would remove existing tags")

// ErrVerifyFailed means tags were written but a read-back found existing
// tags missing.
var ErrVerifyFailed = errors.New("tag verification failed after write")

const maxConflictRetries = 3

// TagStore reads and writes a guest's raw tag string with its config digest.
// *proxmox.NodeClient implements it; tests use an in-memory fake.
type TagStore interface {
	GetGuestTags(vmid int, gtype proxmox.GuestType) (tags, digest string, err error)
	SetGuestTags(vmid int, gtype proxmox.GuestType, tags, digest string) error
}

// TagDiff is the before/after tag state for one guest.
type TagDiff struct {
	VMID      int
	Name      string
	GuestType string

	// Before is the raw tag string read from the guest config.
	Before string
	// After is the raw tag string that is (or would be) written.
	After string

	NewTags    []string // tags added by this run
	Removed    []string // existing tags missing from After; must be empty
	MergedTags []string // tokens of After, in order

	WouldChange bool // true when NewTags is non-empty
	Applied     bool // true once written and verified
	Err         error
}

// SplitTags splits a raw Proxmox tag string into tokens, keeping each token
// byte-for-byte. Proxmox accepts ';', ',' and whitespace as separators.
func SplitTags(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
}

// PlanTags merges generated tags into the existing raw tag string.
// Existing tokens are kept exactly as they are and in order; generated tags
// not already present (compared case-insensitively, as Proxmox does) are
// appended in sorted order.
func PlanTags(vmid int, name, gtype, existingRaw string, generated []string) TagDiff {
	existing := SplitTags(existingRaw)
	have := make(map[string]bool, len(existing))
	for _, t := range existing {
		have[strings.ToLower(t)] = true
	}

	gen := append([]string(nil), generated...)
	sort.Strings(gen)
	var added []string
	for _, t := range gen {
		t = strings.TrimSpace(t)
		key := strings.ToLower(t)
		if t == "" || have[key] {
			continue
		}
		have[key] = true
		added = append(added, t)
	}

	merged := append(append([]string(nil), existing...), added...)
	return TagDiff{
		VMID:        vmid,
		Name:        name,
		GuestType:   gtype,
		Before:      existingRaw,
		After:       strings.Join(merged, ";"),
		NewTags:     added,
		Removed:     missingTags(existing, merged),
		MergedTags:  merged,
		WouldChange: len(added) > 0,
	}
}

// missingTags returns the tokens of before that are absent from after.
// Comparison is exact (byte-for-byte).
func missingTags(before, after []string) []string {
	present := make(map[string]bool, len(after))
	for _, t := range after {
		present[t] = true
	}
	var missing []string
	for _, t := range before {
		if !present[t] {
			missing = append(missing, t)
		}
	}
	return missing
}

// ApplyTags re-reads the guest's current tags, merges the generated tags in,
// writes the union guarded by the config digest, and verifies by reading
// back. It writes nothing when no tags would be added. The returned diff
// reflects what was actually merged against.
func ApplyTags(store TagStore, vmid int, name string, gtype proxmox.GuestType, generated []string) (TagDiff, error) {
	var diff TagDiff
	for attempt := 1; attempt <= maxConflictRetries; attempt++ {
		before, digest, err := store.GetGuestTags(vmid, gtype)
		if err != nil {
			// Without the current tags a write cannot be made safe.
			return TagDiff{VMID: vmid, Name: name, GuestType: string(gtype)},
				fmt.Errorf("read current tags for %s (%d): %w; nothing written", name, vmid, err)
		}

		diff = PlanTags(vmid, name, string(gtype), before, generated)
		if len(diff.Removed) > 0 {
			return diff, fmt.Errorf("%w: %s (%d) would lose %s",
				ErrWouldRemove, name, vmid, strings.Join(diff.Removed, ", "))
		}
		if !diff.WouldChange {
			return diff, nil
		}

		err = store.SetGuestTags(vmid, gtype, diff.After, digest)
		if errors.Is(err, proxmox.ErrConfigModified) {
			continue // config changed under us: re-read and re-merge
		}
		if err != nil {
			return diff, fmt.Errorf("write tags for %s (%d): %w", name, vmid, err)
		}
		return verifyTags(store, diff)
	}
	return diff, fmt.Errorf("write tags for %s (%d): config kept changing during %d attempts; nothing written",
		name, vmid, maxConflictRetries)
}

// verifyTags reads the tags back and checks that every tag present before
// the write, and every tag added, is still there. Proxmox may normalise case,
// so presence is compared case-insensitively.
func verifyTags(store TagStore, diff TagDiff) (TagDiff, error) {
	gtype := proxmox.GuestType(diff.GuestType)
	got, _, err := store.GetGuestTags(diff.VMID, gtype)
	if err != nil {
		return diff, fmt.Errorf("%w: %s (%d): read-back failed: %v", ErrVerifyFailed, diff.Name, diff.VMID, err)
	}
	present := map[string]bool{}
	for _, t := range SplitTags(got) {
		present[strings.ToLower(t)] = true
	}
	var lost []string
	for _, t := range diff.MergedTags {
		if !present[strings.ToLower(t)] {
			lost = append(lost, t)
		}
	}
	if len(lost) > 0 {
		return diff, fmt.Errorf("%w: %s (%d) is missing %s after write; tags before this run were %q",
			ErrVerifyFailed, diff.Name, diff.VMID, strings.Join(lost, ", "), diff.Before)
	}
	diff.Applied = true
	return diff, nil
}

// ParseTagString splits a tag string into a sorted, deduplicated, lowercased
// slice. For display and reports only: never feed its output into a write.
func ParseTagString(tagStr string) []string {
	var tags []string
	for _, t := range SplitTags(tagStr) {
		tags = append(tags, strings.ToLower(t))
	}
	return deduplicateTags(tags)
}

// FormatTagString joins tags with ';' in sorted order. For display only.
func FormatTagString(tags []string) string {
	sorted := append([]string(nil), tags...)
	sort.Strings(sorted)
	return strings.Join(sorted, ";")
}
