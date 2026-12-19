package tagger

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/richknowles/pct-svcmap/proxmox"
)

// fakeStore is an in-memory guest config that behaves like Proxmox for
// tags: writes replace the whole field and are refused on a stale digest.
type fakeStore struct {
	tags    string
	version int

	writes int
	// beforeWrite runs inside SetGuestTags before the digest check, to
	// simulate another writer editing the config mid-run.
	beforeWrite func(s *fakeStore)
	// dropOnWrite simulates a backend that silently loses a tag.
	dropOnWrite string
}

func (s *fakeStore) digest() string { return fmt.Sprintf("d%d", s.version) }

func (s *fakeStore) GetGuestTags(int, proxmox.GuestType) (string, string, error) {
	return s.tags, s.digest(), nil
}

func (s *fakeStore) SetGuestTags(_ int, _ proxmox.GuestType, tags, digest string) error {
	if s.beforeWrite != nil {
		f := s.beforeWrite
		s.beforeWrite = nil
		f(s)
	}
	if digest != "" && digest != s.digest() {
		return fmt.Errorf("%w: digest mismatch", proxmox.ErrConfigModified)
	}
	if s.dropOnWrite != "" {
		var kept []string
		for _, t := range SplitTags(tags) {
			if t != s.dropOnWrite {
				kept = append(kept, t)
			}
		}
		tags = strings.Join(kept, ";")
	}
	s.tags = tags
	s.version++
	s.writes++
	return nil
}

// A guest carrying hand-made tags, the shape that has been wiped twice.
// Mixed case, mixed separators and a hand-entered duplicate are all
// deliberate: none of them may be "cleaned up".
const fixtureTags = "Prod;backup-daily,media 8096;Prod"

func TestApplyPreservesExistingTagsByteForByte(t *testing.T) {
	s := &fakeStore{tags: fixtureTags}
	before := SplitTags(fixtureTags)

	diff, err := ApplyTags(s, 105, "jellyfin", proxmox.GuestTypeLXC, []string{"lxc", "8096", "8920"})
	if err != nil {
		t.Fatalf("ApplyTags: %v", err)
	}
	if len(diff.Removed) != 0 {
		t.Fatalf("removed tags: %v", diff.Removed)
	}

	after := SplitTags(s.tags)
	if !reflect.DeepEqual(after[:len(before)], before) {
		t.Fatalf("existing tags not preserved byte-for-byte:\n before %q\n after  %q", before, after[:len(before)])
	}
	if got, want := after[len(before):], []string{"8920", "lxc"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("appended tags = %q, want %q (8096 already present)", got, want)
	}
}

func TestApplyNoNewTagsWritesNothing(t *testing.T) {
	s := &fakeStore{tags: fixtureTags}
	diff, err := ApplyTags(s, 105, "jellyfin", proxmox.GuestTypeLXC, []string{"prod", "MEDIA", "8096"})
	if err != nil {
		t.Fatalf("ApplyTags: %v", err)
	}
	if diff.WouldChange || s.writes != 0 {
		t.Fatalf("expected no write, got WouldChange=%v writes=%d", diff.WouldChange, s.writes)
	}
	if s.tags != fixtureTags {
		t.Fatalf("tags changed without a write: %q", s.tags)
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	s := &fakeStore{tags: fixtureTags}
	gen := []string{"lxc", "8096", "8920"}

	if _, err := ApplyTags(s, 105, "jellyfin", proxmox.GuestTypeLXC, gen); err != nil {
		t.Fatalf("first run: %v", err)
	}
	afterFirst := s.tags

	second, err := ApplyTags(s, 105, "jellyfin", proxmox.GuestTypeLXC, gen)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if second.WouldChange || len(second.NewTags) != 0 || len(second.Removed) != 0 {
		t.Fatalf("second run produced a diff: %+v", second)
	}
	if s.writes != 1 || s.tags != afterFirst {
		t.Fatalf("second run wrote: writes=%d tags=%q", s.writes, s.tags)
	}
}

// The scan-start snapshot is stale by the time tags are written. A tag added
// in the Proxmox UI (or by another tool) during the scan must survive.
func TestApplyIgnoresStaleSnapshotAndKeepsConcurrentEdits(t *testing.T) {
	s := &fakeStore{tags: "prod"}
	// Someone adds "keep-me" after the scan started but before tagging.
	s.tags = "prod;keep-me"

	if _, err := ApplyTags(s, 105, "web", proxmox.GuestTypeLXC, []string{"port-8080"}); err != nil {
		t.Fatalf("ApplyTags: %v", err)
	}
	if s.tags != "prod;keep-me;port-8080" {
		t.Fatalf("tags = %q, want prod;keep-me;port-8080", s.tags)
	}
}

// Another writer edits the config between our read and our write. The digest
// makes our write fail; we must re-read and re-merge, not clobber.
func TestApplyRetriesOnDigestConflict(t *testing.T) {
	s := &fakeStore{tags: "prod"}
	s.beforeWrite = func(s *fakeStore) {
		s.tags = "prod;added-meanwhile"
		s.version++
	}

	diff, err := ApplyTags(s, 105, "web", proxmox.GuestTypeLXC, []string{"port-8080"})
	if err != nil {
		t.Fatalf("ApplyTags: %v", err)
	}
	if s.tags != "prod;added-meanwhile;port-8080" {
		t.Fatalf("tags = %q, concurrent edit lost", s.tags)
	}
	if diff.Before != "prod;added-meanwhile" {
		t.Fatalf("diff.Before = %q, want the re-read value", diff.Before)
	}
}

func TestApplyFailsLoudlyWhenReadBackIsMissingTags(t *testing.T) {
	s := &fakeStore{tags: "prod;media", dropOnWrite: "media"}
	_, err := ApplyTags(s, 105, "web", proxmox.GuestTypeLXC, []string{"port-8080"})
	if !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("err = %v, want ErrVerifyFailed", err)
	}
	if !strings.Contains(err.Error(), `"prod;media"`) {
		t.Fatalf("error should carry the original tags for restore: %v", err)
	}
}

type failingRead struct{ fakeStore }

func (f *failingRead) GetGuestTags(int, proxmox.GuestType) (string, string, error) {
	return "", "", errors.New("pvesh: connection refused")
}

// If the current tags cannot be read, nothing may be written: writing the
// generated set alone is exactly how tags get wiped.
func TestApplyWritesNothingWhenCurrentTagsUnreadable(t *testing.T) {
	s := &failingRead{}
	if _, err := ApplyTags(s, 105, "web", proxmox.GuestTypeLXC, []string{"port-8080"}); err == nil {
		t.Fatal("expected an error")
	}
	if s.writes != 0 {
		t.Fatalf("wrote %d times with unreadable tags", s.writes)
	}
}

func TestPlanNeverRemoves(t *testing.T) {
	cases := []string{"", "a", "A;b;A", "x,y z", "  spaced ;; out  "}
	for _, raw := range cases {
		d := PlanTags(1, "g", "lxc", raw, []string{"a", "new", "B"})
		if len(d.Removed) != 0 {
			t.Errorf("PlanTags(%q) removed %v", raw, d.Removed)
		}
		for _, tok := range SplitTags(raw) {
			if !strings.Contains(";"+d.After+";", ";"+tok+";") {
				t.Errorf("PlanTags(%q): token %q missing from %q", raw, tok, d.After)
			}
		}
	}
}
