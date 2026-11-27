// Package core holds the logic of the Switchyard service: connecting, the watchdog, lists, config import and the local API.
package core

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// FwResult is the answer of the firewall bridge (ps/fw.ps1).
type FwResult struct {
	OK       bool     `json:"ok"`
	Error    string   `json:"error"`
	Narrowed int      `json:"narrowed"`
	Open     []string `json:"open"`
	Restored int      `json:"restored"`
	Active   bool     `json:"active"`  // the kill switch is installed (its rules or its backup exist)
	Blocked  bool     `json:"blocked"` // outbound is blocked by default on every profile
	Intact   bool     `json:"intact"`  // blocked and all required rules are in place
	Lock     string   `json:"lock"`    // open, locked, missing
}

// Firewall actions understood by the bridge.
const (
	FwEnable  = "enable"
	FwDisable = "disable"
	FwSuspend = "suspend"
	FwLock    = "lock"
	FwUnlock  = "unlock"
	FwLimit   = "limit"
	FwStatus  = "status"
)

// ProcessInfo is a running program.
type ProcessInfo struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Track string `json:"track"` // "vpn" or "direct" if a rule already covers the program, "" otherwise
}

// Platform is everything that touches Windows: the sing-box process, the firewall and the process list.
type Platform interface {
	InstallDir() string
	StartSingBox(dataDir string) error
	StopSingBox()
	SingBoxRunning() bool
	// SingBox runs sing-box with arguments and returns its combined output.
	SingBox(args ...string) (string, error)
	Firewall(action, serverIP string) (FwResult, error)
	Processes() ([]ProcessInfo, error)
}

// Net is everything that goes over the network.
type Net interface {
	// ProbeTunnel makes a fresh request through the probe SOCKS, which is bound to the tunnel.
	ProbeTunnel(ctx context.Context) (ip string, ok bool)
	// CheckURL makes a request the way any program would: through the TUN and on by sing-box's rules.
	CheckURL(ctx context.Context, url string) bool
	// DirectIP asks which address sites see when the request goes past the VPN. It uses the
	// "direct" SOCKS of sing-box, closed with the secret, so the answer does not depend on the lists.
	DirectIP(ctx context.Context, secret string) string
	FetchViaTunnel(ctx context.Context, url string, max int64) ([]byte, error)
	Resolve(ctx context.Context, host string) (string, error)
}

// Timing holds the intervals of the controller. Tests shorten them.
type Timing struct {
	Tick          time.Duration // watchdog period
	ConnectWait   time.Duration // how long to wait for the tunnel when connecting
	ConnectPoll   time.Duration
	CheckTries    int
	CheckPause    time.Duration
	Integrity     time.Duration
	Narrow        time.Duration
	DirectIP      time.Duration
	BootGrace     time.Duration // how long "connecting" is shown after start before "blocked"
	FailThreshold int
}

// DefaultTiming is used by the real service.
func DefaultTiming() Timing {
	return Timing{
		Tick:          10 * time.Second,
		ConnectWait:   45 * time.Second,
		ConnectPoll:   2 * time.Second,
		CheckTries:    4,
		CheckPause:    2 * time.Second,
		Integrity:     2 * time.Minute,
		Narrow:        10 * time.Minute,
		DirectIP:      5 * time.Minute,
		BootGrace:     60 * time.Second,
		FailThreshold: 2,
	}
}

// ParseFwOutput finds the answer line of the firewall bridge ("KSRESULT {json}") in its output.
func ParseFwOutput(out string) (FwResult, bool) {
	var res FwResult
	found := false
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "KSRESULT "); ok {
			var r FwResult
			if json.Unmarshal([]byte(rest), &r) == nil {
				res, found = r, true
			}
		}
	}
	return res, found
}
