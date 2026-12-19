package main

import (
	"testing"
	"time"

	"github.com/richknowles/pct-svcmap/scanner"
)

func TestProgressLine(t *testing.T) {
	r := scanner.GuestScanResult{VMID: 102, Name: "gitea", Status: "running"}
	if got, want := progressLine(12, 48, 9*time.Second, r), "[======>                 ] 12/48  9s  gitea (102)"; got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got, want := progressLine(48, 48, 61*time.Second, r), "[========================] 48/48  1m1s  gitea (102)"; got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	r.ScanError = "timeout"
	if got := progressLine(1, 2, 0, r); got != "[============>           ] 1/2  0s  gitea (102) (error)" {
		t.Fatalf("got %q", got)
	}
}
