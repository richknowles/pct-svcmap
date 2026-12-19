package scanner

import (
	"time"

	"github.com/richknowles/pct-svcmap/webui"
)

// RiskLevel categorises the severity of a risky service finding.
type RiskLevel string

const (
	RiskCritical RiskLevel = "CRITICAL"
	RiskHigh     RiskLevel = "HIGH"
	RiskMedium   RiskLevel = "MEDIUM"
)

// Service represents a single listening network service on a guest.
type Service struct {
	Protocol    string
	Port        int
	BindAddr    string
	ProcessName string
	PID         int
	IsRisky     bool
	RiskReason  string
	RiskLevel   RiskLevel
	Remediation string
}

// DockerPort is one published port mapping from a Docker container.
type DockerPort struct {
	HostIP        string
	HostPort      int
	ContainerPort int
	Protocol      string
}

// DockerContainer represents a running Docker container with mapped ports.
type DockerContainer struct {
	ID    string
	Name  string
	Image string
	Ports []DockerPort
}

// DetectionMethod records which fallback method was used for service detection.
type DetectionMethod string

const (
	DetectionSS      DetectionMethod = "ss"
	DetectionLSOF    DetectionMethod = "lsof"
	DetectionProcNet DetectionMethod = "proc/net"
	DetectionNmap    DetectionMethod = "nmap"
	DetectionFailed  DetectionMethod = "failed"
	DetectionSkipped DetectionMethod = "skipped"
)

// GuestScanResult is the complete scan output for a single guest.
type GuestScanResult struct {
	VMID             int
	Name             string
	GuestType        string
	Status           string
	IPs              []string
	Domains          []string
	Services         []Service
	DockerContainers []DockerContainer
	DockerAvailable  bool
	AgentAvailable   bool
	DetectionMethod  DetectionMethod
	ScanError        string
	ScannedAt        time.Time
	ExistingTags     string
	GeneratedTags    []string
	TagsApplied      bool
	NotesApplied     bool

	// Web-UI detection (see package webui). UIs become port tags;
	// candidates are reported but never tagged.
	WebUI webui.Result
}

// ScanConfig holds all runtime configuration passed to the worker pool.
type ScanConfig struct {
	Node           string
	Workers        int
	TimeoutSecs    int
	IncludeStopped bool
	FilterGlob     string
	Verbose        bool
	NmapMode       string
	WebUI          webui.Config
	// Progress, if set, is called once per guest as its scan finishes,
	// from the collecting goroutine (never concurrently).
	Progress func(done, total int, r GuestScanResult)
}
