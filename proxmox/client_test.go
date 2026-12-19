package proxmox

import (
	"strings"
	"testing"
	"time"
)

// A command whose child keeps stdout open (as lxc-attach does under pct exec)
// must still return soon after its timeout, not hang the scan.
func TestRunCommandTimeoutKillsChildren(t *testing.T) {
	start := time.Now()
	_, err := RunCommand(ExecConfig{TimeoutSecs: 1}, "sh", "-c", "sleep 30 & sleep 30")
	if took := time.Since(start); took > 6*time.Second {
		t.Fatalf("RunCommand took %v after a 1s timeout", took)
	}
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("want a timeout error, got %v", err)
	}
}
