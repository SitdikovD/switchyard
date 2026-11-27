//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"switchyard/internal/awg"
	"switchyard/internal/core"
)

const createNoWindow = 0x08000000

func hidden(cmd *exec.Cmd) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return cmd
}

func installDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func dataDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "Switchyard")
}

func systemTool(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", name)
}

// winPlatform is the real Windows side of the service.
type winPlatform struct {
	install string
	data    string

	mu      sync.Mutex
	cmd     *exec.Cmd
	running bool
}

func newPlatform() *winPlatform { return &winPlatform{install: installDir(), data: dataDir()} }

func (p *winPlatform) InstallDir() string { return p.install }
func (p *winPlatform) boxPath() string    { return filepath.Join(p.install, "sing-box.exe") }

func (p *winPlatform) StartSingBox(dir string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		return nil
	}
	killStrays(p.boxPath())
	cmd := hidden(exec.Command(p.boxPath(), "run", "-c", "config.json", "-D", dir))
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		return err
	}
	p.cmd, p.running = cmd, true
	go func() {
		_ = cmd.Wait()
		p.mu.Lock()
		if p.cmd == cmd {
			p.cmd, p.running = nil, false
		}
		p.mu.Unlock()
	}()
	return nil
}

func (p *winPlatform) StopSingBox() {
	p.mu.Lock()
	cmd := p.cmd
	p.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		for i := 0; i < 50 && p.SingBoxRunning(); i++ {
			time.Sleep(100 * time.Millisecond)
		}
	}
	killStrays(p.boxPath())
}

func (p *winPlatform) SingBoxRunning() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running
}

func (p *winPlatform) SingBox(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := hidden(exec.CommandContext(ctx, p.boxPath(), args...)).CombinedOutput()
	return string(out), err
}

// Firewall runs ps\fw.ps1 and reads its one-line answer.
func (p *winPlatform) Firewall(action, serverIP string) (core.FwResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	args := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", filepath.Join(p.install, "ps", "fw.ps1"),
		"-Action", action,
		"-Exe", p.boxPath(),
		"-StateDir", filepath.Join(p.data, "state"),
		"-LogFile", filepath.Join(p.data, "firewall.log"),
		"-TunV4", awg.TunV4, "-TunV6", awg.TunV6,
	}
	if serverIP != "" {
		args = append(args, "-ServerIp", serverIP)
	}
	out, runErr := hidden(exec.CommandContext(ctx, ps, args...)).CombinedOutput()
	res, found := core.ParseFwOutput(string(out))
	if !found {
		tail := strings.TrimSpace(string(out))
		if len(tail) > 600 {
			tail = tail[len(tail)-600:]
		}
		if runErr != nil {
			return res, fmt.Errorf("PowerShell не выполнил действие %s: %v. %s", action, runErr, tail)
		}
		return res, fmt.Errorf("PowerShell не вернул ответ на действие %s. %s", action, tail)
	}
	if !res.OK {
		return res, errors.New(res.Error)
	}
	return res, nil
}

// eachProcess calls f for every process with its id and executable name.
func eachProcess(f func(pid uint32, name string)) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		f(e.ProcessID, windows.UTF16ToString(e.ExeFile[:]))
	}
	return nil
}

func processPath(pid uint32, access uint32) (string, windows.Handle) {
	h, err := windows.OpenProcess(access, false, pid)
	if err != nil {
		return "", 0
	}
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		windows.CloseHandle(h)
		return "", 0
	}
	return windows.UTF16ToString(buf[:size]), h
}

// killStrays ends sing-box processes left from a previous run of the service.
func killStrays(boxPath string) {
	_ = eachProcess(func(pid uint32, name string) {
		if !strings.EqualFold(name, "sing-box.exe") {
			return
		}
		path, h := processPath(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE)
		if h == 0 {
			return
		}
		defer windows.CloseHandle(h)
		if strings.EqualFold(path, boxPath) {
			_ = windows.TerminateProcess(h, 1)
		}
	})
	time.Sleep(200 * time.Millisecond)
}

// Processes lists running programs outside the Windows folder, one line per executable.
func (p *winPlatform) Processes() ([]core.ProcessInfo, error) {
	sysRoot := strings.ToLower(os.Getenv("SystemRoot")) + `\`
	own := strings.ToLower(p.install) + `\`
	seen := map[string]bool{}
	var out []core.ProcessInfo
	err := eachProcess(func(pid uint32, name string) {
		if pid <= 4 {
			return
		}
		path, h := processPath(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
		if h == 0 {
			return
		}
		windows.CloseHandle(h)
		low := strings.ToLower(path)
		if seen[low] || strings.HasPrefix(low, sysRoot) || strings.HasPrefix(low, own) {
			return
		}
		seen[low] = true
		out = append(out, core.ProcessInfo{Name: filepath.Base(path), Path: path})
	})
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, err
}

// protectDataDir makes the data folder writable only by the system and administrators:
// the service runs as SYSTEM and must not read anything an ordinary program could plant there.
// The "public" subfolder is readable by users: the tray app finds the port and token in it.
func protectDataDir(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "public"), 0o755); err != nil {
		return err
	}
	icacls := systemTool("icacls.exe")
	steps := [][]string{
		{dir, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"},
		{dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q"},
		{filepath.Join(dir, "*"), "/reset", "/T", "/C", "/Q"},
		{filepath.Join(dir, "public"), "/grant:r", "*S-1-5-32-545:(OI)(CI)RX", "/Q"},
	}
	var firstErr error
	for i, args := range steps {
		if out, err := hidden(exec.Command(icacls, args...)).CombinedOutput(); err != nil && firstErr == nil && i != 0 && i != 2 {
			firstErr = fmt.Errorf("icacls %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return firstErr
}
