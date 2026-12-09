package proxmox

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ExecConfig holds timeout and verbosity settings for all command executions.
type ExecConfig struct {
	TimeoutSecs int
	Verbose     bool
}

// RunCommand executes a command with a per-call context timeout.
// Every pvesh, pct, and qm invocation flows through this function.
// Returns stdout bytes; on failure the error carries the command's stderr so
// callers can tell failures apart (e.g. a config digest conflict).
func RunCommand(cfg ExecConfig, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		time.Duration(cfg.TimeoutSecs)*time.Second,
	)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("timeout after %ds: %s %v", cfg.TimeoutSecs, name, args)
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("%s %s: %w: %s", name, firstArgs(args), err, msg)
		}
		return nil, fmt.Errorf("%s %s: %w", name, firstArgs(args), err)
	}
	return stdout.Bytes(), nil
}

// firstArgs renders the leading arguments of a command for error messages,
// leaving out long values such as a full notes body.
func firstArgs(args []string) string {
	const max = 4
	out := args
	if len(out) > max {
		out = out[:max]
	}
	s := strings.Join(out, " ")
	if len(args) > max {
		s += " ..."
	}
	return s
}
