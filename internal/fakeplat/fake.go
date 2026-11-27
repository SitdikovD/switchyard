// Package fakeplat imitates Windows for tests and for the development server:
// a sing-box process, a firewall and a network whose behaviour can be scripted.
package fakeplat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"switchyard/internal/core"
)

// World is the shared state of the imitation.
type World struct {
	mu sync.Mutex

	Install string // install folder (must contain rules/*.srs)
	BoxPath string // a real sing-box binary for "check"; empty: checks are imitated

	// process
	Running        bool
	StartErr       error
	ExitAfterStart bool // sing-box starts and exits at once
	Starts         int
	BoxTun         bool   // the running config captures the programs (has the virtual adapter)
	BoxFinal       string // where it sends everything without a rule
	BoxSets        int    // how many lists its routing uses
	BoxProtected   bool   // the firewall cannot hold sing-box back (as on Windows, where it protects its own traffic)

	// firewall
	Active     bool
	Blocked    bool
	Broken     bool // somebody removed one of the kill switch rules
	Lock       string
	Pending    int // foreign allow rules waiting to be narrowed
	OpenRules  []string
	EnableErr  error
	SuspendErr error
	FwDelay    time.Duration
	Calls      []string

	// network
	TunnelUp         bool // the VPN server answers
	TunBroken        bool // programs do not get into the tunnel
	DirectBroken     bool // DNS or the direct route does not work through sing-box
	BreakWhenBlocked bool // traffic stops once outbound is blocked (a third-party firewall interferes)
	VpnIP            string
	DirectIPValue    string
	Hosts            map[string]string
	Files            map[string][]byte
	DeadServers      map[string]bool // server IPs that never answer
	ServerIP         func() string   // which server the running config points at

	Procs []core.ProcessInfo
}

func NewWorld(install string) *World {
	return &World{
		Install: install, Lock: "missing", TunnelUp: true,
		VpnIP: "198.51.100.7", DirectIPValue: "95.31.1.2",
		Hosts: map[string]string{}, Files: map[string][]byte{}, DeadServers: map[string]bool{"192.0.2.1": true},
		BoxProtected: true,
		Procs: []core.ProcessInfo{
			{Name: "chrome.exe", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
			{Name: "cs2.exe", Path: `E:\SteamLibrary\steamapps\common\Counter-Strike Global Offensive\game\bin\win64\cs2.exe`},
			{Name: "Discord.exe", Path: `C:\Users\user\AppData\Local\Discord\app-1.0.9175\Discord.exe`},
			{Name: "steam.exe", Path: `C:\Program Files (x86)\Steam\steam.exe`},
			{Name: "Telegram.exe", Path: `C:\Users\user\AppData\Roaming\Telegram Desktop\Telegram.exe`},
		},
	}
}

// Do runs f with the world locked: tests use it to change the scenario.
func (w *World) Do(f func(w *World)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f(w)
}

func (w *World) CallLog() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string{}, w.Calls...)
}

// ---- core.Platform

type Platform struct{ W *World }

func (p Platform) InstallDir() string { return p.W.Install }

func (p Platform) StartSingBox(dataDir string) error {
	w := p.W
	w.mu.Lock()
	defer w.mu.Unlock()
	w.Calls = append(w.Calls, "box:start")
	if w.StartErr != nil {
		return w.StartErr
	}
	w.Starts++
	w.Running = !w.ExitAfterStart
	// what the config that was just started does with the programs' traffic
	w.BoxTun, w.BoxFinal, w.BoxSets = false, "", 0
	var cfg struct {
		Inbounds []struct {
			Type string `json:"type"`
		} `json:"inbounds"`
		Route struct {
			Final string `json:"final"`
			Rules []struct {
				RuleSet []string `json:"rule_set"`
			} `json:"rules"`
		} `json:"route"`
	}
	if data, err := os.ReadFile(filepath.Join(dataDir, "config.json")); err == nil && json.Unmarshal(data, &cfg) == nil {
		for _, in := range cfg.Inbounds {
			if in.Type == "tun" {
				w.BoxTun = true
			}
		}
		w.BoxFinal = cfg.Route.Final
		for _, r := range cfg.Route.Rules {
			w.BoxSets += len(r.RuleSet)
		}
	}
	return nil
}

func (p Platform) StopSingBox() {
	w := p.W
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.Running {
		w.Calls = append(w.Calls, "box:stop")
	}
	w.Running = false
}

func (p Platform) SingBoxRunning() bool {
	p.W.mu.Lock()
	defer p.W.mu.Unlock()
	return p.W.Running
}

func (p Platform) SingBox(args ...string) (string, error) {
	if p.W.BoxPath != "" {
		out, err := exec.Command(p.W.BoxPath, args...).CombinedOutput()
		return string(out), err
	}
	if len(args) == 0 {
		return "", errors.New("no arguments")
	}
	switch args[0] {
	case "version":
		return "sing-box version 1.14.4-lx.37 (imitation)\n", nil
	case "check":
		for i, a := range args {
			if a == "-c" && i+1 < len(args) {
				data, err := os.ReadFile(args[i+1])
				if err != nil {
					return "FATAL open config: " + err.Error(), err
				}
				if strings.Contains(string(data), "BADCONFIG") {
					return "FATAL[0000] decode config: imitation of a rejected config", errors.New("exit status 1")
				}
			}
		}
		return "", nil
	case "rule-set":
		data, err := os.ReadFile(args[len(args)-1])
		if err != nil || len(data) == 0 || data[0] == 0 {
			return "FATAL[0000] invalid sing-box rule-set file", errors.New("exit status 1")
		}
		return "", nil
	}
	return "", nil
}

func (p Platform) Firewall(action, serverIP string) (core.FwResult, error) {
	w := p.W
	w.mu.Lock()
	delay := w.FwDelay
	w.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.Calls = append(w.Calls, "fw:"+action)
	res := core.FwResult{OK: true}
	fail := func(err error) (core.FwResult, error) {
		return core.FwResult{Error: err.Error()}, err
	}
	switch action {
	case core.FwEnable:
		if w.EnableErr != nil {
			return fail(w.EnableErr)
		}
		w.Active, w.Blocked, w.Broken, w.Lock = true, true, false, "open"
		res.Narrowed, w.Pending = w.Pending, 0
		res.Open = append([]string{}, w.OpenRules...)
	case core.FwDisable:
		w.Active, w.Blocked, w.Broken, w.Lock = false, false, false, "missing"
	case core.FwSuspend:
		if w.SuspendErr != nil {
			return fail(w.SuspendErr)
		}
		w.Blocked = false
	case core.FwLock:
		if !w.Active || w.Broken {
			return fail(errors.New("rule VPNKS-SingBox not found"))
		}
		if serverIP == "" {
			return fail(errors.New("ServerIp is required for lock"))
		}
		w.Lock = "locked"
	case core.FwUnlock:
		if !w.Active || w.Broken {
			return fail(errors.New("rule VPNKS-SingBox not found"))
		}
		w.Lock = "open"
	case core.FwLimit:
		res.Narrowed, w.Pending = w.Pending, 0
	case core.FwStatus:
	default:
		return fail(fmt.Errorf("unknown action %s", action))
	}
	res.Active, res.Blocked, res.Lock = w.Active, w.Blocked, w.Lock
	res.Intact = w.Active && w.Blocked && !w.Broken
	return res, nil
}

func (p Platform) Processes() ([]core.ProcessInfo, error) {
	p.W.mu.Lock()
	defer p.W.mu.Unlock()
	return append([]core.ProcessInfo{}, p.W.Procs...), nil
}

// ---- core.Net

type Net struct{ W *World }

// tunnelWorks: sing-box runs, the server answers. A locked rule still lets sing-box reach the server.
func (w *World) tunnelWorks() bool {
	if !w.Running || !w.TunnelUp {
		return false
	}
	if w.ServerIP != nil && w.DeadServers[w.ServerIP()] {
		return false
	}
	return true
}

func (n Net) ProbeTunnel(ctx context.Context) (string, bool) {
	w := n.W
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tunnelWorks() {
		return w.VpnIP, true
	}
	return "", false
}

func (n Net) CheckURL(ctx context.Context, url string) bool {
	w := n.W
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.Running || !w.BoxTun {
		return !w.Blocked // programs are not captured: direct internet, unless the kill switch blocks everything
	}
	if w.BreakWhenBlocked && w.Blocked {
		return false
	}
	if strings.Contains(url, "1.1.1.1") {
		return w.tunnelWorks() && !w.TunBroken
	}
	// A direct request needs a direct route in the running config; without one it shares the fate of
	// the tunnel. The narrowed firewall rule stops it only if the firewall really holds sing-box back,
	// which on Windows it does not.
	if w.BoxSets == 0 && w.BoxFinal != "direct" {
		return w.tunnelWorks() && !w.TunBroken // no direct route: this request goes into the tunnel too
	}
	return !w.DirectBroken && (w.Lock != "locked" || w.BoxProtected)
}

// DirectIP: the "direct" door of sing-box is there only while sing-box runs.
func (n Net) DirectIP(ctx context.Context, secret string) string {
	n.W.mu.Lock()
	defer n.W.mu.Unlock()
	if !n.W.Running || (n.W.Lock == "locked" && !n.W.BoxProtected) {
		return ""
	}
	return n.W.DirectIPValue
}

func (n Net) FetchViaTunnel(ctx context.Context, url string, max int64) ([]byte, error) {
	w := n.W
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.tunnelWorks() {
		return nil, errors.New("tunnel is down")
	}
	data, ok := w.Files[url]
	if !ok {
		return nil, errors.New("сервер ответил кодом 404")
	}
	return data, nil
}

func (n Net) Resolve(ctx context.Context, host string) (string, error) {
	n.W.mu.Lock()
	defer n.W.mu.Unlock()
	if ip, ok := n.W.Hosts[host]; ok {
		return ip, nil
	}
	return "", errors.New("no such host")
}
