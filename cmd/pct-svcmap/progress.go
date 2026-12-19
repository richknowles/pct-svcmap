package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/richknowles/pct-svcmap/scanner"
)

// progressBar returns a scanner.ScanConfig.Progress callback that redraws one
// line on w: a bar, done/total, elapsed time and the guest that just finished.
// The line ends with a newline once every guest is done.
func progressBar(w io.Writer, start time.Time) func(done, total int, r scanner.GuestScanResult) {
	return func(done, total int, r scanner.GuestScanResult) {
		fmt.Fprintf(w, "\r\033[K%s", progressLine(done, total, time.Since(start), r))
		if done >= total {
			fmt.Fprintln(w)
		}
	}
}

// progressLine renders the line itself, with no terminal control codes.
func progressLine(done, total int, elapsed time.Duration, r scanner.GuestScanResult) string {
	const width = 24
	filled := 0
	if total > 0 {
		filled = done * width / total
	}
	bar := strings.Repeat("=", filled)
	if filled < width {
		bar += ">" + strings.Repeat(" ", width-filled-1)
	}
	name := r.Name
	if len(name) > 24 {
		name = name[:23] + "~"
	}
	mark := ""
	if r.ScanError != "" && r.Status == "running" {
		mark = " (error)"
	}
	return fmt.Sprintf("[%s] %d/%d  %s  %s (%d)%s", bar, done, total, elapsed.Round(time.Second), name, r.VMID, mark)
}
