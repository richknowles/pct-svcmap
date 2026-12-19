package proxmox

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// NodeClient wraps ExecConfig and node name for all Proxmox API calls.
type NodeClient struct {
	Node string
	Cfg  ExecConfig
}

// ListLXC returns all LXC containers on the node.
func (c *NodeClient) ListLXC() ([]LXCGuest, error) {
	data, err := RunCommand(c.Cfg, "pvesh", "get",
		fmt.Sprintf("/nodes/%s/lxc", c.Node),
		"--output-format", "json",
	)
	if err != nil {
		return nil, fmt.Errorf("list lxc: %w", err)
	}
	var guests []LXCGuest
	if err := json.Unmarshal(data, &guests); err != nil {
		return nil, fmt.Errorf("parse lxc list: %w", err)
	}
	return guests, nil
}

// ListQEMU returns all QEMU VMs on the node.
func (c *NodeClient) ListQEMU() ([]QEMUGuest, error) {
	data, err := RunCommand(c.Cfg, "pvesh", "get",
		fmt.Sprintf("/nodes/%s/qemu", c.Node),
		"--output-format", "json",
	)
	if err != nil {
		return nil, fmt.Errorf("list qemu: %w", err)
	}
	var guests []QEMUGuest
	if err := json.Unmarshal(data, &guests); err != nil {
		return nil, fmt.Errorf("parse qemu list: %w", err)
	}
	return guests, nil
}

// GetLXCIPs executes `ip -j addr` inside an LXC container and returns
// all non-loopback IPv4 addresses. Falls back to `hostname -I` on BusyBox/Alpine.
func (c *NodeClient) GetLXCIPs(vmid int) ([]string, error) {
	data, err := c.ExecInLXC(vmid, "ip", "-j", "addr")
	if err == nil {
		if ips, parseErr := parseIPsFromLXC(data); parseErr == nil {
			return ips, nil
		}
	}
	// BusyBox (Alpine) doesn't support `ip -j`; fall back to hostname -I
	data, err = c.ExecInLXC(vmid, "hostname", "-I")
	if err != nil {
		return nil, err
	}
	return parseIPsFromHostname(data), nil
}

// GetQEMUIPs fetches IPs via the QEMU guest agent network interface query.
// Tries the modern `qm guest cmd` form first, falls back to the legacy subcommand.
func (c *NodeClient) GetQEMUIPs(vmid int) ([]string, error) {
	data, err := RunCommand(c.Cfg, "qm", "guest", "cmd",
		fmt.Sprintf("%d", vmid), "network-get-interfaces",
	)
	if err != nil {
		// Legacy Proxmox versions: qm guest network-get-interfaces <vmid>
		data, err = RunCommand(c.Cfg, "qm", "guest", "network-get-interfaces",
			fmt.Sprintf("%d", vmid),
		)
		if err != nil {
			return nil, err
		}
	}
	return parseIPsFromQEMU(data)
}

// CheckQEMUAgent returns true if the QEMU guest agent responds within timeout.
func (c *NodeClient) CheckQEMUAgent(vmid int) bool {
	_, err := RunCommand(c.Cfg, "pvesh", "get",
		fmt.Sprintf("/nodes/%s/qemu/%d/agent/info", c.Node, vmid),
		"--output-format", "json",
	)
	return err == nil
}

// ExecInLXC runs a command inside an LXC container via pct exec.
func (c *NodeClient) ExecInLXC(vmid int, args ...string) ([]byte, error) {
	pctArgs := append([]string{"exec", fmt.Sprintf("%d", vmid), "--"}, args...)
	return RunCommand(c.Cfg, "pct", pctArgs...)
}

// ExecInQEMU runs a command inside a QEMU VM via qm guest exec.
func (c *NodeClient) ExecInQEMU(vmid int, args ...string) ([]byte, error) {
	qmArgs := append([]string{"guest", "exec", fmt.Sprintf("%d", vmid), "--"}, args...)
	return RunCommand(c.Cfg, "qm", qmArgs...)
}

// ErrConfigModified means Proxmox refused a write because the guest config
// changed after it was read (digest mismatch). The caller should re-read,
// re-merge and retry rather than overwrite someone else's change.
var ErrConfigModified = errors.New("guest config was modified since it was read")

func (c *NodeClient) configPath(vmid int, gtype GuestType) string {
	return fmt.Sprintf("/nodes/%s/%s/%d/config", c.Node, string(gtype), vmid)
}

// GetGuestConfig reads a guest's current config straight from Proxmox.
// This is the authoritative source for tags and notes; the guest list
// endpoint is a snapshot from scan start and must not be used for writes.
func (c *NodeClient) GetGuestConfig(vmid int, gtype GuestType) (*GuestConfigEntry, error) {
	data, err := RunCommand(c.Cfg, "pvesh", "get", c.configPath(vmid, gtype), "--output-format", "json")
	if err != nil {
		return nil, err
	}
	var cfg GuestConfigEntry
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse guest config: %w", err)
	}
	return &cfg, nil
}

// GetGuestTags returns the guest's current raw tag string and config digest.
func (c *NodeClient) GetGuestTags(vmid int, gtype GuestType) (string, string, error) {
	cfg, err := c.GetGuestConfig(vmid, gtype)
	if err != nil {
		return "", "", err
	}
	return cfg.Tags, cfg.Digest, nil
}

// SetGuestTags writes the full tag string. Proxmox replaces the tags field
// wholesale, so tags must already be the union of current and new tags.
// A non-empty digest makes the write fail with ErrConfigModified if the
// config changed after it was read.
func (c *NodeClient) SetGuestTags(vmid int, gtype GuestType, tags, digest string) error {
	return c.setConfig(vmid, gtype, digest, "--tags", tags)
}

// GetGuestNotes returns the guest's current description and config digest.
func (c *NodeClient) GetGuestNotes(vmid int, gtype GuestType) (string, string, error) {
	cfg, err := c.GetGuestConfig(vmid, gtype)
	if err != nil {
		return "", "", err
	}
	return cfg.Description, cfg.Digest, nil
}

// SetGuestNotes writes the description/notes field. The text is passed as a
// direct argument (no shell). Digest semantics match SetGuestTags.
func (c *NodeClient) SetGuestNotes(vmid int, gtype GuestType, notes, digest string) error {
	return c.setConfig(vmid, gtype, digest, "--description", notes)
}

func (c *NodeClient) setConfig(vmid int, gtype GuestType, digest string, kv ...string) error {
	args := append([]string{"set", c.configPath(vmid, gtype)}, kv...)
	if digest != "" {
		args = append(args, "--digest", digest)
	}
	_, err := RunCommand(c.Cfg, "pvesh", args...)
	if err != nil && isDigestConflict(err) {
		return fmt.Errorf("%w: %v", ErrConfigModified, err)
	}
	return err
}

// isDigestConflict recognises Proxmox's refusal of a stale-digest write.
func isDigestConflict(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "modified configuration") ||
		strings.Contains(msg, "file changed by other user") ||
		strings.Contains(msg, "digest")
}

func parseIPsFromLXC(data []byte) ([]string, error) {
	var entries []IPAddrEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse ip addr: %w", err)
	}
	var ips []string
	for _, entry := range entries {
		for _, a := range entry.AddrInfo {
			if a.Family == "inet" {
				ips = append(ips, a.Local)
			}
		}
	}
	return filterLoopback(ips), nil
}

func parseIPsFromQEMU(data []byte) ([]string, error) {
	// qm guest cmd wraps the agent response: {"result": [...]}
	var wrapped struct {
		Result []QMNetInterface `json:"result"`
	}
	if err := json.Unmarshal(data, &wrapped); err == nil && len(wrapped.Result) > 0 {
		return extractQEMUIPs(wrapped.Result), nil
	}
	// Legacy qm guest network-get-interfaces returns the array directly
	var ifaces []QMNetInterface
	if err := json.Unmarshal(data, &ifaces); err != nil {
		return nil, fmt.Errorf("parse qm net: %w", err)
	}
	return extractQEMUIPs(ifaces), nil
}

func extractQEMUIPs(ifaces []QMNetInterface) []string {
	var ips []string
	for _, iface := range ifaces {
		for _, a := range iface.IPAddresses {
			if a.IPAddressType == "ipv4" {
				ips = append(ips, a.IPAddress)
			}
		}
	}
	return filterLoopback(ips)
}

// parseIPsFromHostname parses the space-separated output of `hostname -I`.
func parseIPsFromHostname(data []byte) []string {
	var ips []string
	for _, p := range strings.Fields(string(data)) {
		if !strings.Contains(p, ":") { // skip IPv6
			ips = append(ips, p)
		}
	}
	return filterLoopback(ips)
}

func filterLoopback(ips []string) []string {
	var out []string
	for _, ip := range ips {
		if !strings.HasPrefix(ip, "127.") && !strings.HasPrefix(ip, "169.254.") {
			out = append(out, ip)
		}
	}
	return out
}
