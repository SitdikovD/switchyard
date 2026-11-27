//go:build windows

package main

import (
	"bytes"
	"context"
	goembed "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"fyne.io/systray"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"switchyard/internal/awg"
	"switchyard/internal/core"
	"switchyard/internal/ui"
)

const serviceName = "Switchyard"

// The tray icons: the fork from the application icon in four states, each drawn twice,
// for a dark taskbar and for a light one (build/icons.py).
//
//go:embed build/icons/tray-*.ico
var trayIcons goembed.FS

const (
	trayOn   = "on"   // connected: the three signal colours
	trayOff  = "off"  // grey
	trayWait = "wait" // amber: connecting, or the VPN does not answer
	trayStop = "stop" // red: the kill switch has shut the traffic
)

func trayIcon(state string, light bool) []byte {
	name := "build/icons/tray-" + state
	if light {
		name += "-light"
	}
	b, err := trayIcons.ReadFile(name + ".ico")
	if err != nil {
		b, _ = trayIcons.ReadFile("build/icons/tray-" + trayOff + ".ico")
	}
	return b
}

// lightTaskbar reports whether Windows draws the taskbar light; the icon then needs dark lines.
func lightTaskbar() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("SystemUsesLightTheme")
	return err == nil && v == 1
}

func run(args []string) int {
	if isSvc, err := svc.IsWindowsService(); err == nil && isSvc {
		return runService()
	}
	cmd := ""
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "service":
		return runService()
	case "install":
		return report("install", cmdInstall())
	case "uninstall":
		return report("uninstall", cmdUninstall())
	case "stop":
		return report("stop", stopService(30*time.Second))
	case "tray":
		return runTray(false)
	case "window":
		return runWindow()
	case "":
		return runTray(true)
	}
	return 2
}

// report writes the result of an install step where the installer can show it.
func report(step string, err error) int {
	logPath := filepath.Join(dataDir(), "install.log")
	_ = os.MkdirAll(dataDir(), 0o755)
	f, ferr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if ferr == nil {
		defer f.Close()
		if err != nil {
			fmt.Fprintf(f, "%s  %s: ОШИБКА: %v\r\n", time.Now().Format("2006-01-02 15:04:05"), step, err)
		} else {
			fmt.Fprintf(f, "%s  %s: готово\r\n", time.Now().Format("2006-01-02 15:04:05"), step)
		}
	}
	if err != nil {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------- service

type service struct{}

func (service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	// Report "running" at once and start the heavy part beside it:
	// Windows gives a service little time to answer.
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	plat := newPlatform()
	ctl := core.NewController(plat, core.NewRealNet(awg.ProbePort, awg.DirectPort, awg.DirectUser), plat.data, version, core.DefaultTiming())
	var srv *core.Server
	failed := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		defer close(started)
		_ = protectDataDir(plat.data)
		if err := ctl.Startup(); err != nil {
			failed <- err
			return
		}
		s, err := core.NewServer(ctl, ui.FS())
		if err != nil {
			failed <- err
			return
		}
		srv = s
		go func() {
			if err := s.Serve(); err != nil {
				failed <- err
			}
		}()
	}()
	code := uint32(0)
loop:
	for {
		select {
		case err := <-failed:
			report("service", err)
			code = 1
			break loop
		case c := <-requests:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				break loop
			}
		}
	}
	status <- svc.Status{State: svc.StopPending}
	<-started
	if srv != nil {
		srv.Close()
	}
	ctl.Shutdown()
	return code != 0, code
}

func runService() int {
	if err := svc.Run(serviceName, service{}); err != nil {
		report("service", err)
		return 1
	}
	return 0
}

func stopService(wait time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return nil // not installed
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil && st.State != svc.StopPending {
			return err
		}
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		st, err = s.Query()
		if err == nil && st.State == svc.Stopped {
			killStrays(filepath.Join(installDir(), "sing-box.exe"))
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("служба не остановилась вовремя")
}

// cmdInstall registers (or updates) the service and starts it. Run elevated by the installer.
func cmdInstall() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	for _, f := range []string{"sing-box.exe", `ps\fw.ps1`, `ps\firewall.ps1`, `rules\geosite-ru.srs`, `rules\geoip-ru.srs`} {
		if _, err := os.Stat(filepath.Join(installDir(), f)); err != nil {
			return fmt.Errorf("в папке программы нет файла %s", f)
		}
	}
	if err := protectDataDir(dataDir()); err != nil {
		return err
	}
	if err := stopService(30 * time.Second); err != nil {
		return err
	}
	// VPNKit, the previous name of this program: its server config and lists come over once
	oldData := filepath.Join(filepath.Dir(dataDir()), "VPNKit")
	if moved, err := core.MigrateFrom(oldData, dataDir()); err != nil {
		report("перенос настроек VPNKit", err)
	} else if moved {
		report("перенос настроек VPNKit", nil)
		_ = os.RemoveAll(oldData)
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	cfg := mgr.Config{
		DisplayName: "Switchyard",
		Description: "VPN через sing-box с раздельным туннелированием и kill switch. Держит туннель и следит за брандмауэром.",
		StartType:   mgr.StartAutomatic,
	}
	s, err := m.OpenService(serviceName)
	if err == nil {
		cur, cerr := s.Config()
		if cerr != nil {
			s.Close()
			return cerr
		}
		cur.DisplayName, cur.Description, cur.StartType = cfg.DisplayName, cfg.Description, cfg.StartType
		cur.BinaryPathName = `"` + exe + `" service`
		if err := s.UpdateConfig(cur); err != nil {
			s.Close()
			return err
		}
	} else {
		s, err = m.CreateService(serviceName, exe, cfg, "service")
		if err != nil {
			return err
		}
	}
	defer s.Close()
	// restart the service if it ever crashes
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 86400)
	if err := s.Start(); err != nil {
		return fmt.Errorf("служба не запустилась: %w", err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err == nil && st.State == svc.Running {
			if _, err := core.ReadUIInfo(core.Store{Dir: dataDir()}.UIInfo()); err == nil {
				return nil
			}
		}
		if err == nil && st.State == svc.Stopped {
			return errors.New("служба запустилась и сразу остановилась, подробности в install.log")
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("служба не ответила за минуту")
}

// cmdUninstall stops everything, puts the firewall back the way it was and removes the service.
func cmdUninstall() error {
	stopErr := stopService(30 * time.Second)
	plat := newPlatform()
	plat.StopSingBox()
	_, fwErr := plat.Firewall(core.FwDisable, "")
	if m, err := mgr.Connect(); err == nil {
		if s, err := m.OpenService(serviceName); err == nil {
			_ = s.Delete()
			s.Close()
		}
		m.Disconnect()
	}
	if fwErr != nil {
		return fmt.Errorf("не удалось вернуть брандмауэр: %w", fwErr)
	}
	return stopErr
}

// ---------------------------------------------------------------- tray

func messageBox(text string) {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("Switchyard")
	_, _ = windows.MessageBox(0, t, c, windows.MB_OK|windows.MB_ICONINFORMATION)
}

func uiInfo() (core.UIInfo, error) {
	return core.ReadUIInfo(core.Store{Dir: dataDir()}.UIInfo())
}

const serviceDownText = "Служба Switchyard не запущена.\n\nЗапусти её: Пуск, «Службы», Switchyard, «Запустить». Или переустанови программу."

// showPanel brings the panel to the front or starts it. The panel is a separate process:
// if it cannot work on this computer (no WebView2, or it fails while starting),
// the same interface opens as a browser window instead.
func showPanel() {
	if focusPanel() {
		return
	}
	if _, err := uiInfo(); err != nil {
		messageBox(serviceDownText)
		return
	}
	if exe, err := os.Executable(); err == nil {
		cmd := exec.Command(exe, "window")
		cmd.Dir = installDir()
		if cmd.Start() == nil {
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				var exit *exec.ExitError
				if err == nil || !errors.As(err, &exit) || (exit.ExitCode() != exitNoWebView && exit.ExitCode() != 1) {
					return // closed by the user, or handed over to a window that is already open
				}
			case <-time.After(6 * time.Second):
				return // up and running
			}
		}
	}
	openInBrowser()
}

// openInBrowser shows the interface as an app window of Edge or Chrome; failing that, in the default browser.
func openInBrowser() {
	info, err := uiInfo()
	if err != nil {
		messageBox(serviceDownText)
		return
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/#t=%s", info.Port, info.Token)
	var candidates []string
	for _, base := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles"), os.Getenv("LocalAppData")} {
		if base == "" {
			continue
		}
		candidates = append(candidates,
			filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"))
	}
	for _, exe := range candidates {
		if _, err := os.Stat(exe); err == nil {
			if exec.Command(exe, "--app="+url, "--window-size=416,720", "--no-first-run", "--no-default-browser-check").Start() == nil {
				return
			}
		}
	}
	_ = exec.Command(systemTool("rundll32.exe"), "url.dll,FileProtocolHandler", url).Start()
}

// openWindow is what the icon calls: it must not block the icon's own thread.
func openWindow() { go showPanel() }

type trayState struct {
	Phase     string `json:"phase"`
	Desired   bool   `json:"desired"`
	HasConfig bool   `json:"hasConfig"`
	Busy      string `json:"busy"`
	VpnIP     string `json:"vpnIp"`
}

var trayClient = &http.Client{Transport: &http.Transport{Proxy: nil}}

// refusal is the service answering "no" with a reason, as opposed to not answering at all.
type refusal string

func (r refusal) Error() string { return string(r) }

func apiCall(method, path string, timeout time.Duration, into any) error {
	info, err := uiInfo()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", info.Port, path), bytes.NewReader(nil))
	if err != nil {
		return err
	}
	req.Header.Set("X-Switchyard-Token", info.Token)
	resp, err := trayClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		_ = json.NewDecoder(resp.Body).Decode(&e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return refusal(e.Error)
	}
	if into != nil {
		return json.NewDecoder(resp.Body).Decode(into)
	}
	return nil
}

func runTray(open bool) int {
	name, _ := windows.UTF16PtrFromString(`Local\SwitchyardTray`)
	if _, err := windows.CreateMutex(nil, false, name); errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		// the icon is already there: a second start only opens the window
		if open {
			showPanel()
		}
		return 0
	}
	systray.Run(func() { trayReady(open) }, func() {})
	return 0
}

func trayReady(open bool) {
	systray.SetIcon(trayIcon(trayOff, lightTaskbar()))
	systray.SetTooltip("Switchyard")
	mOpen := systray.AddMenuItem("Открыть Switchyard", "")
	mToggle := systray.AddMenuItem("Подключить", "")
	systray.AddSeparator()
	mQuit := systray.AddMenuItem("Выход", "Отключить VPN и закрыть программу")
	systray.SetOnTapped(openWindow)

	var mu sync.Mutex
	last := trayState{Phase: "?"}
	lastLight := false
	acting := false

	show := func(st trayState, ok, light bool) {
		icon, tip, title, enabled := trayOff, "Switchyard: служба не отвечает", "Подключить", false
		if ok {
			wantsOn := st.Desired || st.Phase == core.PhaseConnecting
			enabled = wantsOn || st.HasConfig
			if wantsOn {
				title = "Отключить"
			}
			switch st.Phase {
			case core.PhaseOn:
				icon, tip = trayOn, "Switchyard: подключено"
				if st.VpnIP != "" {
					tip += ", " + st.VpnIP
				}
			case core.PhaseConnecting:
				icon, tip = trayWait, "Switchyard: подключаюсь"
			case core.PhaseBlocked:
				icon, tip = trayStop, "Switchyard: VPN не отвечает, интернет заблокирован"
			case core.PhaseReconnecting:
				icon, tip = trayWait, "Switchyard: VPN не отвечает, работает только прямой трафик"
			case core.PhaseFallback:
				icon, tip = trayWait, "Switchyard: VPN не отвечает, трафик идёт напрямую (kill switch выключен)"
			default:
				icon, tip = trayOff, "Switchyard: отключено, интернет идёт напрямую"
			}
		}
		systray.SetIcon(trayIcon(icon, light))
		systray.SetTooltip(tip)
		mToggle.SetTitle(title)
		mu.Lock()
		busy := acting
		mu.Unlock()
		if enabled && !busy {
			mToggle.Enable()
		} else {
			mToggle.Disable()
		}
	}

	poll := func() {
		var st trayState
		err := apiCall(http.MethodGet, "/api/state", 3*time.Second, &st)
		light := lightTaskbar() // the theme can be switched while the icon is shown
		mu.Lock()
		changed := err != nil || st != last || light != lastLight
		lastLight = light
		if err == nil {
			last = st
		} else {
			last = trayState{Phase: "?"}
		}
		mu.Unlock()
		if changed {
			show(st, err == nil, light)
		}
	}

	go func() {
		poll()
		for range time.Tick(2 * time.Second) {
			poll()
		}
	}()

	go func() {
		for {
			select {
			case <-mOpen.ClickedCh:
				openWindow()
			case <-mToggle.ClickedCh:
				mu.Lock()
				st := last
				if acting {
					mu.Unlock()
					continue
				}
				acting = true
				mu.Unlock()
				mToggle.Disable()
				go func() {
					path := "/api/connect"
					if st.Desired || st.Phase == core.PhaseConnecting {
						path = "/api/disconnect"
					}
					err := apiCall(http.MethodPost, path, 30*time.Minute, nil)
					mu.Lock()
					acting = false
					last = trayState{Phase: "?"} // force a redraw on the next poll
					mu.Unlock()
					poll()
					if err != nil {
						openWindow() // the window shows what went wrong
					}
				}()
			case <-mQuit.ClickedCh:
				// Quit is "switch off and close": the VPN goes off the same way as with "Отключить",
				// then the window and the icon go away. The service stays loaded and idle, so the next
				// start needs no administrator rights.
				mu.Lock()
				acting = true
				mu.Unlock()
				mOpen.Disable()
				mToggle.Disable()
				mQuit.Disable()
				systray.SetTooltip("Switchyard: закрываюсь")
				go func() {
					err := apiCall(http.MethodPost, "/api/disconnect", 2*time.Minute, nil)
					var no refusal
					if errors.As(err, &no) {
						// the VPN could not be switched off: stay, so that it is not left running out of sight
						mu.Lock()
						acting = false
						last = trayState{Phase: "?"}
						mu.Unlock()
						mOpen.Enable()
						mQuit.Enable()
						poll()
						openWindow() // the window shows what went wrong
						return
					}
					// no answer at all means the service is not running: there is nothing left to switch off
					closePanel()
					systray.Quit()
				}()
			}
		}
	}()

	if open {
		openWindow()
	}
}
