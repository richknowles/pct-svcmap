package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/richknowles/pct-svcmap/notes"
	"github.com/richknowles/pct-svcmap/proxmox"
	"github.com/richknowles/pct-svcmap/scanner"
	"github.com/richknowles/pct-svcmap/tagger"
)

// Exit codes for write runs.
const (
	exitWriteFailed = 1 // a write or its verification failed
	exitWouldRemove = 2 // a plan would remove existing data; nothing written
)

// runTagging plans tag changes for every guest from its current config,
// prints the per-guest diff, and writes only when apply is set.
// It never writes if any plan would remove a tag.
func runTagging(w io.Writer, client *proxmox.NodeClient, results []scanner.GuestScanResult, apply bool) ([]tagger.TagDiff, int) {
	sorted := append([]scanner.GuestScanResult(nil), results...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].VMID < sorted[j].VMID })

	// Plan from each guest's current config, not the scan-start snapshot.
	var plans []tagger.TagDiff
	for _, r := range sorted {
		gtype := proxmox.GuestType(r.GuestType)
		before, _, err := client.GetGuestTags(r.VMID, gtype)
		if err != nil {
			plans = append(plans, tagger.TagDiff{VMID: r.VMID, Name: r.Name, GuestType: r.GuestType,
				Err: fmt.Errorf("cannot read current tags: %v", err)})
			continue
		}
		plans = append(plans, tagger.PlanTags(r.VMID, r.Name, r.GuestType, before, r.GeneratedTags))
	}

	printWebUIReport(w, sorted)

	mode := "dry run"
	if apply {
		mode = "--apply"
	}
	fmt.Fprintf(w, "\n=== Tag plan (%s) ===\n", mode)
	unchanged, removing := 0, 0
	for _, p := range plans {
		switch {
		case p.Err != nil:
			fmt.Fprintf(w, "%-6d %-24s SKIP: %v (nothing will be written)\n", p.VMID, p.Name, p.Err)
		case len(p.Removed) > 0:
			removing++
			printTagDiff(w, p)
		case p.WouldChange:
			printTagDiff(w, p)
		default:
			unchanged++
		}
	}
	fmt.Fprintf(w, "%d guest(s) already carry every generated tag; no change.\n", unchanged)

	if removing > 0 {
		fmt.Fprintf(w, "\nERROR: %d guest(s) would LOSE existing tags (see 'removed' above).\n", removing)
		fmt.Fprintln(w, "This is a bug in pct-svcmap. Nothing has been written. Please report it.")
		os.Exit(exitWouldRemove)
	}

	byVMID := map[int]scanner.GuestScanResult{}
	for _, r := range sorted {
		byVMID[r.VMID] = r
	}

	if !apply {
		fmt.Fprintln(w, "Dry run: no tags written. Re-run with --apply to write them.")
		return plans, 0
	}

	code := 0
	for i, p := range plans {
		if p.Err != nil || !p.WouldChange {
			continue
		}
		r := byVMID[p.VMID]
		done, err := tagger.ApplyTags(client, r.VMID, r.Name, proxmox.GuestType(r.GuestType), r.GeneratedTags)
		if err != nil {
			code = exitWriteFailed
			done.Err = err
			fmt.Fprintf(w, "FAILED %d %s: %v\n", r.VMID, r.Name, err)
			if done.Before != "" {
				fmt.Fprintf(w, "       restore with: pvesh set %s --tags '%s'\n",
					fmt.Sprintf("/nodes/%s/%s/%d/config", client.Node, r.GuestType, r.VMID), done.Before)
			}
		} else if done.Applied {
			fmt.Fprintf(w, "wrote  %d %s: +%s (verified)\n", r.VMID, r.Name, strings.Join(done.NewTags, ", "))
		}
		plans[i] = done
	}
	return plans, code
}

// printWebUIReport lists, per guest, the web UIs that will become port tags
// and the candidates that will not, so ambiguous ports are visible instead
// of guessed.
func printWebUIReport(w io.Writer, sorted []scanner.GuestScanResult) {
	fmt.Fprintln(w, "\n=== Web-UI detection ===")
	nUI, nCand, nDocker := 0, 0, 0
	for _, r := range sorted {
		published := tagger.DockerPublishedPorts(r)
		d := r.WebUI
		if len(d.UIs) == 0 && len(d.Candidates) == 0 && d.App == nil {
			continue
		}
		app := ""
		if d.App != nil {
			app = fmt.Sprintf("  [community-scripts: %s]", d.App.Name)
		}
		fmt.Fprintf(w, "%-6d %s%s\n", r.VMID, r.Name, app)
		for _, ui := range d.UIs {
			nUI++
			note := ""
			if published[ui.Port] {
				nDocker++
				note = "  docker: notes only, not tagged"
			}
			fmt.Fprintf(w, "       UI         %-5d %-28s (%s)%s\n", ui.Port, ui.URL, ui.Source, note)
		}
		for _, c := range d.Candidates {
			nCand++
			fmt.Fprintf(w, "       candidate  %-5d not tagged: %s\n", c.Port, c.Reason)
		}
	}
	fmt.Fprintf(w, "%d web UI(s) confirmed; %d candidate(s) listed for review, not tagged.\n", nUI, nCand)
	if nDocker > 0 {
		fmt.Fprintf(w, "%d of those are published by Docker containers: listed in the guest's notes (--notes), not tagged.\n", nDocker)
	}
}

func printTagDiff(w io.Writer, p tagger.TagDiff) {
	removed := "(none)"
	if len(p.Removed) > 0 {
		removed = strings.Join(p.Removed, ", ") + "   <-- REFUSED"
	}
	fmt.Fprintf(w, "%-6d %s\n", p.VMID, p.Name)
	fmt.Fprintf(w, "       before:  %s\n", orDash(p.Before))
	fmt.Fprintf(w, "       added:   %s\n", strings.Join(p.NewTags, ", "))
	fmt.Fprintf(w, "       removed: %s\n", removed)
	fmt.Fprintf(w, "       after:   %s\n", p.After)
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// runNotes plans the pct-svcmap notes block for every guest from its
// current notes, prints the diff, and writes only when apply is set.
func runNotes(w io.Writer, client *proxmox.NodeClient, results []scanner.GuestScanResult, secs []notes.Section, apply bool) int {
	now := time.Now()
	idx := make([]int, len(results))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return results[idx[a]].VMID < results[idx[b]].VMID })

	mode := "dry run"
	if apply {
		mode = "--apply"
	}
	fmt.Fprintf(w, "\n=== Notes plan (%s) ===\n", mode)
	counts := map[notes.Action]int{}
	var todo []int
	for _, i := range idx {
		r := results[i]
		block := notes.Build(r, secs, now)
		existing, _, err := client.GetGuestNotes(r.VMID, proxmox.GuestType(r.GuestType))
		if err != nil {
			counts[notes.ActionRefused]++
			fmt.Fprintf(w, "%-6d %-24s SKIP: cannot read notes: %v (nothing will be written)\n", r.VMID, r.Name, err)
			continue
		}
		d := notes.Plan(r.VMID, r.Name, r.GuestType, existing, block)
		counts[d.Action]++
		switch d.Action {
		case notes.ActionRefused:
			fmt.Fprintf(w, "%-6d %-24s REFUSED: %v\n", r.VMID, r.Name, d.Err)
		case notes.ActionAppend, notes.ActionReplace:
			todo = append(todo, i)
			outside := len(d.Before)
			if d.Action == notes.ActionReplace {
				outside = len(d.After) - len(d.Block)
			}
			fmt.Fprintf(w, "%-6d %s\n", r.VMID, r.Name)
			fmt.Fprintf(w, "       action:  %s\n", d.Action)
			fmt.Fprintf(w, "       outside the markers: %d bytes of your notes, kept byte-for-byte\n", outside)
			fmt.Fprintf(w, "       block (%d bytes):\n", len(d.Block))
			for _, l := range strings.Split(d.Block, "\n") {
				fmt.Fprintf(w, "         | %s\n", l)
			}
		}
	}
	fmt.Fprintf(w, "append %d, replace %d, unchanged %d, nothing to write %d, refused/skipped %d\n",
		counts[notes.ActionAppend], counts[notes.ActionReplace], counts[notes.ActionUnchanged],
		counts[notes.ActionNothing], counts[notes.ActionRefused])

	if !apply {
		fmt.Fprintln(w, "Dry run: no notes written. Re-run with --apply to write them.")
		return 0
	}
	code := 0
	if counts[notes.ActionRefused] > 0 {
		code = exitWriteFailed
	}
	for _, i := range todo {
		r := results[i]
		d, err := notes.Apply(client, r.VMID, r.Name, proxmox.GuestType(r.GuestType), notes.Build(r, secs, now))
		if err != nil {
			code = exitWriteFailed
			fmt.Fprintf(w, "FAILED %d %s: %v\n", r.VMID, r.Name, err)
			continue
		}
		if d.Applied {
			results[i].NotesApplied = true
			fmt.Fprintf(w, "wrote  %d %s: notes %s (verified)\n", r.VMID, r.Name, d.Action)
		}
	}
	return code
}
