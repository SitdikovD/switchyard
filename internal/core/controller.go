package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"switchyard/internal/awg"
	"switchyard/internal/lists"
)

// Phases shown in the window and in the tray.
const (
	PhaseOff          = "off"          // disconnected, the internet works directly
	PhaseConnecting   = "connecting"   // the tunnel is being brought up
	PhaseOn           = "on"           // connected
	PhaseBlocked      = "blocked"      // the VPN does not answer, strict mode: no internet at all
	PhaseReconnecting = "reconnecting" // the VPN does not answer, soft mode: direct traffic still works
	PhaseFallback     = "fallback"     // the VPN does not answer, kill switch off: everything goes direct
)

// Where "everything else" goes.
const (
	RestVPN    = "vpn"
	RestDirect = "direct"
)

// What the running sing-box does with the programs' traffic.
const (
	boxNormal = ""      // by the settings
	boxProbe  = "probe" // nothing is captured: kill switch off and the VPN is down
	boxLock   = "lock"  // everything but the home network goes into the tunnel: strict mode and the VPN is down
)

// drillAddr stands in for the server during a drill: an address reserved for documentation,
// which nothing on the internet answers at.
const drillAddr = "192.0.2.1"

// How long a drill may last before the service ends it by itself.
const drillLimit = 6 * time.Minute

const (
	urlTrace  = "https://1.1.1.1/cdn-cgi/trace"
	urlDirect = "https://ya.ru"
)

// State is the snapshot the interface shows.
type State struct {
	Phase      string   `json:"phase"`
	Desired    bool     `json:"desired"`
	HasConfig  bool     `json:"hasConfig"`
	Server     string   `json:"server"`
	ServerHost string   `json:"serverHost"`
	ConfName   string   `json:"confName"`
	Addresses  []string `json:"addresses"`
	AWG        bool     `json:"awg"`
	AWGGen     int      `json:"awgGen"`
	Mode       string   `json:"mode"`
	Drill      bool     `json:"drill"` // the outage is staged by the self-test
	KillSwitch bool     `json:"killSwitch"`
	Split      bool     `json:"split"` // false: everything goes through the VPN
	Rest       string   `json:"rest"`  // where everything without a rule goes: vpn or direct
	VpnIP      string   `json:"vpnIp"`
	DirectIP   string   `json:"directIp"`
	Busy       string   `json:"busy"`
	Step       int      `json:"step"` // while connecting: 1 tunnel, 2 routes, 3 protection, 4 final check; 0 otherwise
	LastError  string   `json:"lastError"`
	OpenRules  []string `json:"openRules"`
	Since      int64    `json:"since"`
	Version    string   `json:"version"`
	Engine     string   `json:"engine"`
}

// ConfigSummary is what the window shows after a config is loaded. It never contains keys.
type ConfigSummary struct {
	Server    string   `json:"server"`
	Host      string   `json:"host"`
	Addresses []string `json:"addresses"`
	AWG       bool     `json:"awg"`
	Warnings  []string `json:"warnings"`
}

// UserError is a problem the person can fix; its text is shown as is.
type UserError struct{ Msg string }

func (e UserError) Error() string { return e.Msg }

func userErr(format string, args ...any) error { return UserError{fmt.Sprintf(format, args...)} }

// Controller owns the connection state. Operations and watchdog ticks never run at the same time.
type Controller struct {
	plat    Platform
	net     Net
	store   Store
	log     *Logger
	timing  Timing
	version string
	now     func() time.Time
	sleep   func(time.Duration)

	opMu sync.Mutex // one operation or one tick at a time

	mu       sync.Mutex // guards everything below
	st       State
	settings Settings
	lists    map[string][]string

	fails         int
	fallback      bool // kill switch off and the VPN is down: sing-box runs without the virtual adapter
	backs         int  // good probes in a row while in fallback
	lockdown      bool // strict mode and the VPN is down: sing-box sends everything into the dead tunnel
	drill         bool // a staged outage: sing-box is pointed at an address nothing answers at
	drillUntil    time.Time
	locked        *bool // nil: the state of the sing-box rule is unknown
	nextIntegrity time.Time
	nextNarrow    time.Time
	nextDirectIP  time.Time

	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}

	geoMu sync.Mutex
	geo   map[string]*geoCache
}

func NewController(plat Platform, n Net, dataDir, version string, timing Timing) *Controller {
	store := Store{Dir: dataDir}
	return &Controller{
		plat: plat, net: n, store: store, timing: timing, version: version,
		log: NewLogger(store.LogFile("service")),
		now: time.Now, sleep: time.Sleep,
		stop: make(chan struct{}), done: make(chan struct{}),
	}
}

// Store gives access to file locations (used by the API for logs).
func (c *Controller) Store() Store { return c.store }

// State returns a copy of the current snapshot.
func (c *Controller) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.st
	st.Desired = c.settings.Desired
	st.Mode = c.settings.Mode
	st.Drill = c.drill
	st.KillSwitch = !c.settings.KillSwitchOff
	st.Split = !c.settings.SplitOff
	st.Rest = RestVPN
	if c.settings.RestDirect {
		st.Rest = RestDirect
	}
	st.HasConfig = c.store.HasConfig()
	st.ServerHost = c.settings.ServerHost
	st.ConfName = c.settings.ConfName
	st.Addresses = append([]string{}, c.settings.Addresses...)
	st.AWG = c.settings.AWGParams > 0
	st.AWGGen = c.settings.AWGGen
	st.Server = ""
	if st.HasConfig && c.settings.ServerIP != "" {
		st.Server = net.JoinHostPort(c.settings.ServerIP, fmt.Sprint(c.settings.ServerPort))
	}
	st.OpenRules = append([]string{}, c.st.OpenRules...)
	st.Version = c.version
	return st
}

func (c *Controller) setPhase(phase string) {
	c.mu.Lock()
	if c.st.Phase != phase {
		c.st.Phase = phase
		c.st.Since = c.now().Unix()
	}
	c.mu.Unlock()
}

func (c *Controller) setBusy(text string) {
	c.mu.Lock()
	c.st.Busy = text
	c.mu.Unlock()
}

func (c *Controller) setStep(n int, text string) {
	c.mu.Lock()
	c.st.Step = n
	c.st.Busy = text
	c.mu.Unlock()
}

func (c *Controller) setError(text string) {
	c.mu.Lock()
	c.st.LastError = text
	c.mu.Unlock()
}

func (c *Controller) getSettings() Settings {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settings
}

// Startup prepares the data folder, restores the previous state and starts the watchdog.
func (c *Controller) Startup() error {
	for _, d := range []string{c.store.Dir, c.store.Rules(), c.store.Public(), filepath.Join(c.store.Dir, "state")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.settings = c.store.LoadSettings()
	c.lists = c.store.LoadLists()
	c.st.Phase = PhaseOff
	c.st.Since = c.now().Unix()
	desired := c.settings.Desired
	needSecret := c.settings.Secret == ""
	if needSecret {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err == nil {
			c.settings.Secret = hex.EncodeToString(buf)
		}
	}
	set := c.settings
	c.mu.Unlock()
	if needSecret {
		if err := c.store.SaveSettings(set); err != nil {
			return err
		}
	}

	if out, err := c.plat.SingBox("version"); err == nil {
		c.mu.Lock()
		c.st.Engine = strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
		c.mu.Unlock()
	}
	c.ensureGeo()
	if err := c.writeAllRules(); err != nil {
		c.log.Printf("не удалось записать списки: %v", err)
	}
	if c.store.HasConfig() {
		// The config on disk may come from an older version or from the "probe only" state of a
		// previous run: bring its routing part in line with the settings. The server section is kept.
		if err := c.writeConfig(boxNormal); err != nil {
			c.log.Printf("не удалось обновить конфиг под настройки, оставлен прежний: %v", err)
		} else if set.Template != awg.TemplateVersion {
			c.mu.Lock()
			c.settings.Template = awg.TemplateVersion
			set = c.settings
			c.mu.Unlock()
			if err := c.store.SaveSettings(set); err != nil {
				c.log.Printf("не удалось сохранить настройки: %v", err)
			}
			c.log.Printf("конфиг обновлён до версии правил %d", awg.TemplateVersion)
		}
	}
	c.log.Printf("служба запущена, версия %s, kill switch: %s, режим %s, раздельное туннелирование: %s",
		c.version, yesNo(!set.KillSwitchOff), set.Mode, yesNo(!set.SplitOff))

	if desired && c.store.HasConfig() {
		// The kill switch has been in force since boot. Bring the tunnel up and keep trying.
		c.mu.Lock()
		c.fails = c.timing.FailThreshold
		c.mu.Unlock()
		c.setPhase(PhaseConnecting)
	} else if desired {
		c.mu.Lock()
		c.settings.Desired = false
		c.mu.Unlock()
	}
	go func() {
		if !c.getSettings().Desired {
			c.liftLeftoverBlock()
		}
		c.loop()
	}()
	return nil
}

// options describe the sing-box config for the settings and for what sing-box is wanted to do now.
func (c *Controller) options(set Settings, mode string) awg.Options {
	o := awg.Options{NoSplit: set.SplitOff, RestDirect: set.RestDirect, DirectSecret: set.Secret, ServerIP: set.ServerIP}
	switch mode {
	case boxProbe:
		o.ProbeOnly = true
	case boxLock:
		o.NoSplit, o.RestDirect = true, false
	}
	c.mu.Lock()
	if c.drill {
		o.ServerIP = drillAddr
	}
	c.mu.Unlock()
	return o
}

// boxMode tells which of the three configs sing-box is running with.
func (c *Controller) boxMode() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.fallback:
		return boxProbe
	case c.lockdown:
		return boxLock
	}
	return boxNormal
}

// writeConfig rebuilds the routing part of config.json. The server section is kept.
// If sing-box does not accept the result, the previous file stays.
func (c *Controller) writeConfig(mode string) error {
	old, err := os.ReadFile(c.store.Config())
	if err != nil {
		return err
	}
	fresh, err := awg.Rebuild(old, c.options(c.getSettings(), mode))
	if err != nil {
		return err
	}
	if string(fresh) == string(old) {
		return nil
	}
	if err := os.WriteFile(c.store.ConfigNew(), fresh, 0o600); err != nil {
		return err
	}
	defer os.Remove(c.store.ConfigNew())
	if out, err := c.plat.SingBox("check", "-c", c.store.ConfigNew(), "-D", c.store.Dir); err != nil {
		return fmt.Errorf("sing-box не принял конфиг: %s", lastLines(out, 2))
	}
	return os.Rename(c.store.ConfigNew(), c.store.Config())
}

// restartBox starts sing-box with the config for the given mode. With wait it also makes sure
// the tunnel answers.
func (c *Controller) restartBox(mode string, wait bool) error {
	if err := c.writeConfig(mode); err != nil {
		return err
	}
	c.plat.StopSingBox()
	c.rotateBoxLog()
	if err := c.plat.StartSingBox(c.store.Dir); err != nil {
		return fmt.Errorf("sing-box не запустился: %w", err)
	}
	if !wait {
		return nil
	}
	ip, err := c.waitTunnel()
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.st.VpnIP = ip
	c.mu.Unlock()
	return nil
}

// enterFallback: kill switch is off and the VPN is gone. Programs get the ordinary internet back,
// sing-box stays without the virtual adapter and keeps trying the server.
func (c *Controller) enterFallback() {
	if err := c.restartBox(boxProbe, false); err != nil {
		c.log.Printf("не удалось перевести sing-box в режим ожидания, останавливаю его: %v", err)
		c.plat.StopSingBox()
	}
	c.mu.Lock()
	c.fallback, c.lockdown = true, false
	c.backs = 0
	c.st.VpnIP = ""
	c.mu.Unlock()
	c.setPhase(PhaseFallback)
	c.refreshDirectIP()
}

// applyLockdown is the strict mode inside sing-box. Windows Firewall cannot be relied on to hold
// sing-box itself back (sing-box protects its own traffic from other firewall rules), so while
// the VPN is down sing-box is restarted with a config that has no direct routes at all, and with
// the usual one when the VPN answers again or the mode stops being strict.
func (c *Controller) applyLockdown(want, alive bool) {
	c.mu.Lock()
	locked := c.lockdown
	c.mu.Unlock()
	switch {
	case want && !locked:
		if err := c.restartBox(boxLock, false); err != nil {
			c.log.Printf("не удалось закрыть прямые маршруты в sing-box: %v", err)
			return
		}
		c.mu.Lock()
		c.lockdown = true
		c.mu.Unlock()
		c.log.Printf("прямые маршруты закрыты: до возврата VPN наружу не выходит ничего")
	case !want && locked:
		c.mu.Lock()
		c.lockdown = false
		c.mu.Unlock()
		if err := c.restartBox(boxNormal, alive); err != nil {
			c.mu.Lock()
			c.fails = c.timing.FailThreshold
			c.mu.Unlock()
			c.log.Printf("после возврата обычных маршрутов туннель не ответил: %v", err)
			return
		}
		c.log.Printf("обычные маршруты возвращены")
	}
}

// liftLeftoverBlock: "off" must mean the internet works, so a block left over from a crash is lifted.
func (c *Controller) liftLeftoverBlock() {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if c.getSettings().Desired {
		return
	}
	if st, err := c.plat.Firewall(FwStatus, ""); err == nil && st.Active && st.Blocked {
		c.log.Printf("VPN выключен, а блокировка осталась включённой: снимаю")
		if _, err := c.plat.Firewall(FwSuspend, ""); err != nil {
			c.log.Printf("не удалось снять блокировку: %v", err)
		}
	}
}

func (c *Controller) loop() {
	defer close(c.done)
	t := time.NewTicker(c.timing.Tick)
	defer t.Stop()
	c.Tick()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			c.Tick()
		}
	}
}

// Shutdown stops the watchdog and sing-box. The kill switch stays as it is:
// if the VPN was on, nothing leaves the computer until the service is back.
func (c *Controller) Shutdown() {
	c.stopOnce.Do(func() { close(c.stop) })
	// Wait a little for a running operation, but never hold the service stop for long.
	for i := 0; i < 50; i++ {
		if c.opMu.TryLock() {
			defer c.opMu.Unlock()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	c.plat.StopSingBox()
	c.log.Printf("служба остановлена")
}

// Cleanup removes the kill switch completely and restores the firewall. Used on uninstall.
func (c *Controller) Cleanup() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.plat.StopSingBox()
	_, err := c.plat.Firewall(FwDisable, "")
	return err
}

// ---------------------------------------------------------------- watchdog

// Tick is one round of the watchdog. It is skipped while an operation is running.
func (c *Controller) Tick() {
	if !c.opMu.TryLock() {
		return
	}
	defer c.opMu.Unlock()
	c.tick()
}

// tick does the work of Tick; the caller holds opMu.
func (c *Controller) tick() {
	set := c.getSettings()
	if !set.Desired || !c.store.HasConfig() {
		return
	}
	now := c.now()

	// a forgotten drill must not keep the VPN dead
	c.mu.Lock()
	expired := c.drill && !now.Before(c.drillUntil)
	c.mu.Unlock()
	if expired {
		c.log.Printf("учебный обрыв не был снят вовремя: снимаю")
		c.endDrill()
	}

	// 1. sing-box must be running
	if !c.plat.SingBoxRunning() {
		c.log.Printf("sing-box не запущен, запускаю")
		c.rotateBoxLog()
		if err := c.plat.StartSingBox(c.store.Dir); err != nil {
			c.log.Printf("sing-box не запустился: %v", err)
			c.setError("sing-box не запускается: " + err.Error())
		}
	}

	// 2. does the tunnel answer?
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	ip, alive := c.net.ProbeTunnel(ctx)
	cancel()
	c.mu.Lock()
	if alive {
		if c.fails >= c.timing.FailThreshold {
			c.log.Printf("VPN отвечает")
		}
		c.fails = 0
		if ip != "" {
			c.st.VpnIP = ip
		}
		c.st.LastError = ""
	} else {
		c.fails++
		if c.fails == c.timing.FailThreshold {
			c.log.Printf("VPN не отвечает")
		}
	}
	down := c.fails >= c.timing.FailThreshold
	c.mu.Unlock()

	if set.KillSwitchOff {
		c.tickOpen(alive, down, now)
		return
	}

	// 3. strict mode: while the VPN is down, nothing but the home network gets out.
	// Two layers: the firewall rule of sing-box is narrowed to the server, and sing-box itself
	// loses its direct routes. Right after start the tunnel is given time before the second one.
	want := set.Mode == ModeStrict && down
	c.applyLock(want, set.ServerIP, true)
	c.mu.Lock()
	starting := c.st.Phase == PhaseConnecting && now.Unix()-c.st.Since < int64(c.timing.BootGrace/time.Second)
	c.mu.Unlock()
	c.applyLockdown(want && !starting, alive)
	c.mu.Lock()
	if c.fails >= c.timing.FailThreshold {
		alive, down = false, true // the restart above may have found the tunnel dead again
	}
	c.mu.Unlock()

	// 4. is the kill switch still in place?
	if !now.Before(c.nextIntegrity) {
		c.nextIntegrity = now.Add(c.timing.Integrity)
		if st, err := c.plat.Firewall(FwStatus, ""); err != nil {
			c.log.Printf("проверка брандмауэра не удалась: %v", err)
		} else if !st.Intact {
			c.log.Printf("kill switch в брандмауэре изменён или сброшен, восстанавливаю")
			if r, err := c.plat.Firewall(FwEnable, set.ServerIP); err != nil {
				c.log.Printf("не удалось восстановить kill switch: %v", err)
			} else {
				c.log.Printf("kill switch восстановлен")
				c.setOpenRules(r.Open)
				c.mu.Lock()
				c.locked = nil // the rules were created anew, unlocked
				c.mu.Unlock()
				c.applyLock(want, set.ServerIP, false)
				c.nextNarrow = now.Add(c.timing.Narrow)
			}
		} else if (st.Lock == "locked") != want {
			// the rule and our idea of it disagree (for example after a service restart)
			c.mu.Lock()
			c.locked = nil
			c.mu.Unlock()
			c.applyLock(want, set.ServerIP, false)
		}
	}

	// 5. new allow rules added by Windows and programs
	if !now.Before(c.nextNarrow) {
		c.nextNarrow = now.Add(c.timing.Narrow)
		if r, err := c.plat.Firewall(FwLimit, set.ServerIP); err != nil {
			c.log.Printf("не удалось проверить новые правила: %v", err)
		} else if r.Narrowed > 0 {
			c.log.Printf("закрыто новых разрешающих правил: %d", r.Narrowed)
		}
	}

	// 6. what to show
	c.mu.Lock()
	phase, since := c.st.Phase, c.st.Since
	c.mu.Unlock()
	switch {
	case alive || !down:
		if alive {
			c.setPhase(PhaseOn)
		}
	case phase == PhaseConnecting && now.Unix()-since < int64(c.timing.BootGrace/time.Second):
		// just started: give the tunnel time before calling it down
	case want:
		c.setPhase(PhaseBlocked)
	default:
		c.setPhase(PhaseReconnecting)
	}

	// 7. the address Russian sites see
	if alive && !now.Before(c.nextDirectIP) {
		c.nextDirectIP = now.Add(c.timing.DirectIP)
		c.refreshDirectIP()
	}
}

// tickOpen is the rest of a watchdog round when the kill switch is off: nothing is done in the
// firewall, and a dead VPN means the traffic goes direct until the server is back.
func (c *Controller) tickOpen(alive, down bool, now time.Time) {
	c.mu.Lock()
	fallback := c.fallback
	phase, since := c.st.Phase, c.st.Since
	c.mu.Unlock()
	switch {
	case fallback && alive:
		c.mu.Lock()
		c.backs++
		ready := c.backs >= 2 // one lucky answer is not yet a working server
		c.mu.Unlock()
		if !ready {
			return
		}
		c.log.Printf("VPN снова отвечает, возвращаю трафик в туннель")
		if err := c.restartBox(boxNormal, true); err != nil {
			c.log.Printf("туннель не поднялся, трафик остаётся напрямую: %v", err)
			c.enterFallback()
			return
		}
		c.mu.Lock()
		c.fallback, c.backs, c.fails = false, 0, 0
		c.mu.Unlock()
		c.setPhase(PhaseOn)
		c.nextDirectIP = now.Add(c.timing.DirectIP)
		c.refreshDirectIP()
	case fallback:
		c.mu.Lock()
		c.backs = 0
		c.mu.Unlock()
		c.setPhase(PhaseFallback)
	case alive:
		c.setPhase(PhaseOn)
		if !now.Before(c.nextDirectIP) {
			c.nextDirectIP = now.Add(c.timing.DirectIP)
			c.refreshDirectIP()
		}
	case !down:
		// one failed probe is not yet a verdict
	case phase == PhaseConnecting && now.Unix()-since < int64(c.timing.BootGrace/time.Second):
		// just started: give the tunnel time
	default:
		c.log.Printf("VPN не отвечает, kill switch выключен: трафик идёт напрямую")
		c.enterFallback()
	}
}

func (c *Controller) refreshDirectIP() {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	ip := c.net.DirectIP(ctx, c.getSettings().Secret)
	cancel()
	c.mu.Lock()
	c.st.DirectIP = ip
	c.mu.Unlock()
}

func (c *Controller) setOpenRules(open []string) {
	c.mu.Lock()
	c.st.OpenRules = append([]string{}, open...)
	c.mu.Unlock()
}

// applyLock brings the sing-box firewall rule in line with what is wanted.
func (c *Controller) applyLock(want bool, serverIP string, logChange bool) {
	c.mu.Lock()
	known := c.locked
	c.mu.Unlock()
	if known != nil && *known == want {
		return
	}
	action := FwUnlock
	if want {
		action = FwLock
	}
	if _, err := c.plat.Firewall(action, serverIP); err != nil {
		c.log.Printf("не удалось изменить правило sing-box (%s): %v", action, err)
		return
	}
	if logChange && known != nil {
		if want {
			c.log.Printf("ВКЛЮЧЕНА полная блокировка: VPN недоступен")
		} else {
			c.log.Printf("блокировка снята")
		}
	}
	c.mu.Lock()
	c.locked = &want
	c.mu.Unlock()
}

func (c *Controller) rotateBoxLog() {
	p := c.store.LogFile("singbox")
	if st, err := os.Stat(p); err == nil && st.Size() > 5<<20 {
		os.Remove(p + ".old")
		os.Rename(p, p+".old")
	}
}

// ---------------------------------------------------------------- connect / disconnect

// Connect brings the VPN up. Every step is checked; on failure everything is rolled back
// and the internet keeps working the way it did.
func (c *Controller) Connect() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if c.getSettings().Desired {
		return nil
	}
	if !c.store.HasConfig() {
		return userErr("Сначала загрузи конфиг сервера.")
	}
	c.setError("")
	c.setPhase(PhaseConnecting)
	defer c.setStep(0, "")
	if err := c.connect(); err != nil {
		c.setPhase(PhaseOff)
		c.setError(err.Error())
		c.log.Printf("подключение не удалось: %v", err)
		return err
	}
	return nil
}

func (c *Controller) connect() error {
	set := c.getSettings()
	ks := !set.KillSwitchOff
	c.setStep(1, "Проверяю конфиг")
	if err := c.writeAllRules(); err != nil {
		return err
	}
	c.mu.Lock()
	c.drill, c.fallback, c.lockdown = false, false, false
	c.mu.Unlock()
	if err := c.writeConfig(boxNormal); err != nil {
		return UserError{err.Error()}
	}
	if out, err := c.plat.SingBox("check", "-c", c.store.Config(), "-D", c.store.Dir); err != nil {
		return userErr("sing-box не принял конфиг: %s", lastLines(out, 3))
	}
	wasActive := false
	if st, err := c.plat.Firewall(FwStatus, ""); err == nil {
		wasActive = st.Active
	}

	c.setStep(1, "Поднимаю туннель")
	c.plat.StopSingBox()
	c.rotateBoxLog()
	if err := c.plat.StartSingBox(c.store.Dir); err != nil {
		return userErr("sing-box не запустился: %v", err)
	}
	ip, err := c.waitTunnel()
	if err != nil {
		c.plat.StopSingBox()
		return err
	}

	c.setStep(2, "Проверяю маршруты")
	vpn, direct := c.checkRoutes(set)
	if !vpn {
		// The very first start installs the driver of the virtual adapter, which can take a while.
		c.setStep(2, "Жду виртуальный сетевой адаптер")
		vpn, direct = c.checkRoutes(set)
	}
	if !vpn {
		c.plat.StopSingBox()
		return userErr("Туннель работает, но обычные программы в него не попадают: виртуальный сетевой адаптер не заработал. Подробности в журнале sing-box.")
	}
	if !direct {
		c.plat.StopSingBox()
		return userErr("Не работает DNS или прямой маршрут: ya.ru не открывается через sing-box. Подробности в журнале sing-box.")
	}

	var r FwResult
	if ks {
		if wasActive {
			c.setStep(3, "Включаю защиту")
		} else {
			c.setStep(3, "Включаю защиту. В первый раз это занимает до пары минут")
		}
		rollback := func() {
			action := FwDisable
			if wasActive {
				action = FwSuspend
			}
			if _, err := c.plat.Firewall(action, ""); err != nil {
				c.log.Printf("откат брандмауэра не удался: %v", err)
			}
			c.plat.StopSingBox()
		}
		r, err = c.plat.Firewall(FwEnable, set.ServerIP)
		if err != nil {
			rollback()
			return userErr("Не удалось включить kill switch: %v. Всё возвращено, интернет работает напрямую.", err)
		}

		c.setStep(4, "Проверяю, что с защитой всё работает")
		if okVPN, okDirect := c.checkRoutes(set); !okVPN || !okDirect {
			rollback()
			return userErr("После включения kill switch трафик перестал проходить (через VPN: %s, напрямую: %s). Всё возвращено, интернет работает напрямую. Скорее всего, мешает сторонний антивирус или брандмауэр.", yesNo(okVPN), yesNo(okDirect))
		}
	} else if wasActive {
		// kill switch is switched off in the settings: nothing of ours stays in the firewall
		c.setStep(3, "Kill switch выключен: возвращаю брандмауэр")
		if _, err := c.plat.Firewall(FwDisable, ""); err != nil {
			c.log.Printf("не удалось вернуть брандмауэр: %v", err)
		}
	}

	unlocked := false
	now := c.now()
	c.mu.Lock()
	c.settings.Desired = true
	c.fails = 0
	c.fallback, c.lockdown, c.backs = false, false, 0
	c.locked = nil
	if ks {
		c.locked = &unlocked
	}
	c.st.VpnIP = ip
	c.st.OpenRules = append([]string{}, r.Open...)
	set = c.settings
	c.mu.Unlock()
	c.nextIntegrity = now.Add(c.timing.Integrity)
	c.nextNarrow = now.Add(c.timing.Narrow)
	c.nextDirectIP = now.Add(c.timing.DirectIP)
	if err := c.store.SaveSettings(set); err != nil {
		c.log.Printf("не удалось сохранить настройки: %v", err)
	}
	c.refreshDirectIP()
	c.setPhase(PhaseOn)
	if ks {
		c.log.Printf("подключено к %s, закрыто чужих правил: %d", set.ServerIP, r.Narrowed)
	} else {
		c.log.Printf("подключено к %s, kill switch выключен", set.ServerIP)
	}
	if len(r.Open) > 0 {
		c.log.Printf("ВНИМАНИЕ: не удалось закрыть правил: %d (%s)", len(r.Open), strings.Join(r.Open, "; "))
	}
	return nil
}

// checkRoutes makes two requests the way any program would and tells whether they got through.
// What they prove depends on the mode: when everything without a rule goes direct, there is
// no address that is known to go into the VPN, so only the direct request is made.
func (c *Controller) checkRoutes(set Settings) (vpn, direct bool) {
	vpn = true
	if set.SplitOff || !set.RestDirect {
		vpn = c.checkURL(urlTrace)
	}
	return vpn, c.checkURL(urlDirect)
}

// waitTunnel waits until the tunnel answers. It gives up early if sing-box exits.
func (c *Controller) waitTunnel() (string, error) {
	deadline := c.now().Add(c.timing.ConnectWait)
	for {
		c.sleep(c.timing.ConnectPoll)
		if !c.plat.SingBoxRunning() {
			return "", userErr("sing-box запустился и сразу завершился. Конец его журнала:\n%s", lastLines(tailFile(c.store.LogFile("singbox"), 4000), 6))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		ip, ok := c.net.ProbeTunnel(ctx)
		cancel()
		if ok {
			return ip, nil
		}
		if !c.now().Before(deadline) {
			return "", userErr("Сервер не отвечает. Проверь, что конфиг свежий и что этот сервер сейчас работает.")
		}
	}
}

func (c *Controller) checkURL(url string) bool {
	for i := 0; i < c.timing.CheckTries; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		ok := c.net.CheckURL(ctx, url)
		cancel()
		if ok {
			return true
		}
		c.sleep(c.timing.CheckPause)
	}
	return false
}

// Disconnect turns the VPN off and gives the direct internet back.
func (c *Controller) Disconnect() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.setBusy("Отключаю")
	defer c.setBusy("")
	// The block goes first: if it cannot be lifted, stay connected rather than leave the computer without internet.
	// With the kill switch off there is nothing of ours in the firewall.
	if !c.getSettings().KillSwitchOff {
		if _, err := c.plat.Firewall(FwSuspend, ""); err != nil {
			c.setError("Не удалось снять блокировку: " + err.Error())
			c.log.Printf("отключение не удалось: %v", err)
			return fmt.Errorf("не удалось снять блокировку в брандмауэре: %w", err)
		}
	}
	c.plat.StopSingBox()
	c.mu.Lock()
	c.settings.Desired = false
	c.fails = 0
	c.fallback, c.lockdown, c.drill, c.backs = false, false, false, 0
	c.locked = nil
	c.st.VpnIP = ""
	c.st.DirectIP = ""
	c.st.LastError = ""
	set := c.settings
	c.mu.Unlock()
	if err := c.store.SaveSettings(set); err != nil {
		c.log.Printf("не удалось сохранить настройки: %v", err)
	}
	c.setPhase(PhaseOff)
	c.log.Printf("отключено, интернет идёт напрямую")
	return nil
}

// SetMode switches between strict and soft kill switch.
func (c *Controller) SetMode(mode string) error {
	if mode != ModeStrict && mode != ModeSoft {
		return userErr("Неизвестный режим: %s", mode)
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	c.settings.Mode = mode
	set := c.settings
	down := c.fails >= c.timing.FailThreshold
	c.mu.Unlock()
	if err := c.store.SaveSettings(set); err != nil {
		return err
	}
	c.log.Printf("режим: %s", mode)
	if set.Desired && !set.KillSwitchOff {
		want := mode == ModeStrict && down
		c.applyLock(want, set.ServerIP, true)
		c.applyLockdown(want, false)
		if down {
			if want {
				c.setPhase(PhaseBlocked)
			} else {
				c.setPhase(PhaseReconnecting)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- config

// ImportConfig loads a new server config. If the VPN is on, it switches to the new server
// and goes back to the previous one if the new one does not answer.
func (c *Controller) ImportConfig(name, text string) (*ConfigSummary, error) {
	conf, err := awg.Parse(text)
	if err != nil {
		return nil, UserError{err.Error()}
	}
	serverIP := conf.Host
	if net.ParseIP(conf.Host) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ip, err := c.net.Resolve(ctx, conf.Host)
		cancel()
		if err != nil {
			return nil, userErr("Не удалось узнать IP-адрес сервера %s: %v", conf.Host, err)
		}
		serverIP = ip
		conf.Warnings = append(conf.Warnings, "Сервер задан именем "+conf.Host+". Если его IP-адрес сменится, загрузи конфиг заново.")
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	defer c.setBusy("")
	c.mu.Lock()
	c.drill = false
	c.mu.Unlock()
	opts := c.options(c.getSettings(), boxNormal)
	opts.ServerIP = serverIP
	data, err := conf.Build(opts)
	if err != nil {
		return nil, UserError{err.Error()}
	}
	if err := c.writeAllRules(); err != nil {
		return nil, err
	}
	if err := os.WriteFile(c.store.ConfigNew(), data, 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(c.store.ConfigNew())
	if out, err := c.plat.SingBox("check", "-c", c.store.ConfigNew(), "-D", c.store.Dir); err != nil {
		return nil, userErr("sing-box не принял этот конфиг: %s", lastLines(out, 3))
	}

	prev := c.getSettings()
	next := prev
	next.ServerHost = conf.Host
	next.ServerIP = serverIP
	next.ServerPort = conf.Port
	next.Addresses = conf.Addresses
	next.AWGParams = conf.AWGParams()
	next.AWGGen = conf.Generation()
	next.ConfName = cleanName(name)
	next.ImportedAt = c.now()
	next.Template = awg.TemplateVersion
	summary := &ConfigSummary{
		Server: net.JoinHostPort(serverIP, fmt.Sprint(conf.Port)), Host: conf.Host,
		Addresses: conf.Addresses, AWG: conf.AWGParams() > 0, Warnings: append([]string{}, conf.Warnings...),
	}
	if conf.AWGParams() == 0 {
		summary.Warnings = append(summary.Warnings, "В конфиге нет параметров AmneziaWG: туннель будет обычным WireGuard, без маскировки.")
	}

	if !prev.Desired {
		if err := os.Rename(c.store.ConfigNew(), c.store.Config()); err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.settings = next
		c.mu.Unlock()
		if err := c.store.SaveSettings(next); err != nil {
			return nil, err
		}
		c.setError("")
		c.log.Printf("загружен конфиг %q, сервер %s", next.ConfName, summary.Server)
		return summary, nil
	}

	// The VPN is on: switch servers without lifting the kill switch.
	c.setBusy("Переключаюсь на новый сервер")
	hadPrev := copyFile(c.store.Config(), c.store.ConfigPrev()) == nil
	c.plat.StopSingBox()
	if err := os.Rename(c.store.ConfigNew(), c.store.Config()); err != nil {
		_ = c.plat.StartSingBox(c.store.Dir)
		return nil, err
	}
	if !prev.KillSwitchOff {
		c.mu.Lock()
		c.locked = nil
		c.mu.Unlock()
		c.applyLock(false, next.ServerIP, false) // the new server must be reachable
	}
	c.rotateBoxLog()
	startErr := c.plat.StartSingBox(c.store.Dir)
	var ip string
	if startErr == nil {
		ip, startErr = c.waitTunnel()
	}
	if startErr != nil {
		c.plat.StopSingBox()
		if hadPrev {
			_ = os.Rename(c.store.ConfigPrev(), c.store.Config())
		}
		_ = c.plat.StartSingBox(c.store.Dir)
		c.mu.Lock()
		c.fails = c.timing.FailThreshold
		c.locked = nil
		c.mu.Unlock()
		c.setPhase(PhaseConnecting)
		c.log.Printf("новый конфиг не заработал (%v), возвращён прежний", startErr)
		return nil, userErr("Новый сервер не заработал: %s\n\nВозвращён прежний конфиг, защита не снималась.", startErr.Error())
	}
	os.Remove(c.store.ConfigPrev())
	c.mu.Lock()
	c.settings = next
	c.fails = 0
	c.fallback, c.lockdown, c.backs = false, false, 0
	c.st.VpnIP = ip
	c.st.LastError = ""
	c.mu.Unlock()
	if err := c.store.SaveSettings(next); err != nil {
		c.log.Printf("не удалось сохранить настройки: %v", err)
	}
	c.setPhase(PhaseOn)
	c.refreshDirectIP()
	c.log.Printf("переключено на сервер %s (конфиг %q)", summary.Server, next.ConfName)
	return summary, nil
}

// RemoveConfig deletes the server config. Only while disconnected.
func (c *Controller) RemoveConfig() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	set := c.getSettings()
	if set.Desired {
		return userErr("Сначала отключи VPN.")
	}
	if err := os.Remove(c.store.Config()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	set.ServerHost, set.ServerIP, set.ServerPort, set.Addresses, set.AWGParams, set.ConfName = "", "", 0, nil, 0, ""
	set.AWGGen = 0
	c.mu.Lock()
	c.settings = set
	c.mu.Unlock()
	c.log.Printf("конфиг удалён")
	return c.store.SaveSettings(set)
}

// ---------------------------------------------------------------- lists

// Lists returns copies of the three lists.
func (c *Controller) Lists() map[string][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string][]string{}
	for k, v := range c.lists {
		out[k] = append([]string{}, v...)
	}
	return out
}

// SetList replaces one list. The new rules are checked by sing-box before they replace the working file;
// the running sing-box picks the file up by itself.
func (c *Controller) SetList(kind string, entries []string) ([]string, error) {
	if lists.FileName(kind) == "" {
		return nil, userErr("Неизвестный список: %s", kind)
	}
	normalized, err := lists.Normalize(kind, entries)
	if err != nil {
		return nil, UserError{err.Error()}
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if err := c.writeRules(kind, normalized, true); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.lists[kind] = normalized
	all := map[string][]string{}
	for k, v := range c.lists {
		all[k] = v
	}
	c.mu.Unlock()
	if err := c.store.SaveLists(all); err != nil {
		return nil, err
	}
	c.log.Printf("список %s обновлён, записей: %d", kind, len(normalized))
	return normalized, nil
}

func (c *Controller) writeAllRules() error {
	for kind, entries := range c.Lists() {
		normalized, err := lists.Normalize(kind, entries)
		if err != nil {
			return err
		}
		if err := c.writeRules(kind, normalized, false); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) writeRules(kind string, normalized []string, validate bool) error {
	data, err := lists.RuleSet(kind, normalized)
	if err != nil {
		return UserError{err.Error()}
	}
	final := filepath.Join(c.store.Rules(), lists.FileName(kind))
	if old, err := os.ReadFile(final); err == nil && string(old) == string(data) {
		return nil
	}
	if validate {
		if err := c.checkRules(kind, data); err != nil {
			return err
		}
	}
	// Written in place: sing-box watches this file and reloads it.
	return os.WriteFile(final, data, 0o644)
}

// checkRules lets sing-box read a rule file before it replaces a working one.
func (c *Controller) checkRules(kind string, data []byte) error {
	tmp := filepath.Join(c.store.Rules(), "check-"+lists.FileName(kind))
	cfg := filepath.Join(c.store.Rules(), "check-config.json")
	defer os.Remove(tmp)
	defer os.Remove(cfg)
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	probe, _ := json.Marshal(map[string]any{"route": map[string]any{"rule_set": []any{
		map[string]any{"type": "local", "tag": "check", "format": "source", "path": tmp},
	}}})
	if err := os.WriteFile(cfg, probe, 0o644); err != nil {
		return err
	}
	if out, err := c.plat.SingBox("check", "-c", cfg); err != nil {
		return userErr("sing-box не принял список, рабочий файл не изменён: %s", lastLines(out, 2))
	}
	return nil
}

// ensureGeo copies the bundled lists of Russian domains and addresses into the data folder on first start.
func (c *Controller) ensureGeo() {
	for _, f := range []string{"geosite-ru.srs", "geoip-ru.srs"} {
		dst := filepath.Join(c.store.Rules(), f)
		if st, err := os.Stat(dst); err == nil && st.Size() > 0 {
			continue
		}
		if err := copyFile(filepath.Join(c.plat.InstallDir(), "rules", f), dst); err != nil {
			c.log.Printf("не найден встроенный список %s: %v", f, err)
		}
	}
}

var geoSources = map[string]string{
	"geosite-ru.srs": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
	"geoip-ru.srs":   "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
}

// UpdateGeo downloads fresh lists of Russian domains and addresses through the VPN,
// checks them and only then replaces the working files.
func (c *Controller) UpdateGeo() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if c.State().Phase != PhaseOn {
		return userErr("Списки скачиваются через VPN. Подключись и попробуй снова.")
	}
	c.setBusy("Обновляю списки российских адресов")
	defer c.setBusy("")
	for name, url := range geoSources {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		data, err := c.net.FetchViaTunnel(ctx, url, 20<<20)
		cancel()
		if err != nil {
			return userErr("Не удалось скачать %s: %v", name, err)
		}
		if len(data) < 1000 {
			return userErr("Скачанный %s подозрительно мал, оставлен прежний.", name)
		}
		tmp := filepath.Join(c.store.Rules(), "new-"+name)
		tmpJSON := tmp + ".json"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return err
		}
		out, err := c.plat.SingBox("rule-set", "decompile", "--output", tmpJSON, tmp)
		os.Remove(tmpJSON)
		if err != nil {
			os.Remove(tmp)
			return userErr("Скачанный %s не читается, оставлен прежний: %s", name, lastLines(out, 2))
		}
		if err := copyFile(tmp, filepath.Join(c.store.Rules(), name)); err != nil {
			os.Remove(tmp)
			return err
		}
		os.Remove(tmp)
		c.log.Printf("список %s обновлён, %d байт", name, len(data))
	}
	return nil
}

// SetRoute says where one program or site goes: track is "vpn", "direct" or "none" (remove the rule).
// what is "app", "site" or "auto" (guess from the text). The rule is removed from the opposite track.
func (c *Controller) SetRoute(what, value, track string) (map[string][]string, error) {
	if what == "" || what == "auto" {
		what = lists.Classify(value)
	}
	if what != "app" && what != "site" {
		return nil, userErr("Неизвестный вид правила: %s", what)
	}
	if track != "vpn" && track != "direct" && track != "none" {
		return nil, userErr("Неизвестное направление: %s", track)
	}
	kinds := []string{lists.Direct, lists.VPN}
	if what == "app" {
		kinds = []string{lists.Apps, lists.VPNApps}
	}
	norm, err := lists.Normalize(kinds[0], []string{value})
	if err != nil {
		return nil, UserError{err.Error()}
	}
	if len(norm) == 0 {
		return nil, userErr("Пустое правило.")
	}
	entry := norm[0]
	target := lists.KindFor(what, track)

	c.opMu.Lock()
	defer c.opMu.Unlock()
	cur := c.Lists()
	// the target list first: if sing-box rejects it, nothing has changed yet
	order := kinds
	if target == kinds[1] {
		order = []string{kinds[1], kinds[0]}
	}
	for _, kind := range order {
		next := make([]string, 0, len(cur[kind])+1)
		had := false
		for _, e := range cur[kind] {
			if strings.EqualFold(e, entry) {
				had = true
				continue
			}
			next = append(next, e)
		}
		if kind == target {
			next = append(next, entry)
		} else if !had {
			continue
		}
		if err := c.writeRules(kind, next, true); err != nil {
			return nil, err
		}
		cur[kind] = next
		c.mu.Lock()
		c.lists[kind] = next
		c.mu.Unlock()
	}
	if err := c.store.SaveLists(cur); err != nil {
		return nil, err
	}
	switch track {
	case "none":
		c.log.Printf("правило удалено: %s", entry)
	case "vpn":
		c.log.Printf("правило: %s идёт через VPN", entry)
	default:
		c.log.Printf("правило: %s идёт напрямую", entry)
	}
	return cur, nil
}

// Processes lists running programs for the "add a program" picker.
func (c *Controller) Processes() ([]ProcessInfo, error) {
	procs, err := c.plat.Processes()
	if err != nil {
		return nil, err
	}
	all := c.Lists()
	for i := range procs {
		switch {
		case lists.MatchApp(all[lists.Apps], procs[i].Path):
			procs[i].Track = "direct"
		case lists.MatchApp(all[lists.VPNApps], procs[i].Path):
			procs[i].Track = "vpn"
		}
	}
	return procs, nil
}

// ---------------------------------------------------------------- kill switch and routing modes

func onOff(v bool) string {
	if v {
		return "включён"
	}
	return "выключен"
}

// SetKillSwitch turns the firewall part of the protection on or off. Off means: nothing of ours
// in the Windows Firewall, and if the VPN stops answering, the traffic goes direct until it is back.
func (c *Controller) SetKillSwitch(on bool) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	set := c.getSettings()
	if set.KillSwitchOff == !on {
		return nil
	}
	save := func() {
		c.mu.Lock()
		c.settings.KillSwitchOff = !on
		set = c.settings
		c.mu.Unlock()
		if err := c.store.SaveSettings(set); err != nil {
			c.log.Printf("не удалось сохранить настройки: %v", err)
		}
		c.log.Printf("kill switch %s", onOff(on))
	}
	if !set.Desired {
		save()
		return nil
	}
	defer c.setBusy("")
	if !on {
		c.setBusy("Выключаю kill switch")
		if _, err := c.plat.Firewall(FwDisable, ""); err != nil {
			return userErr("Не удалось вернуть настройки брандмауэра: %v", err)
		}
		c.mu.Lock()
		c.locked = nil
		c.st.OpenRules = nil
		c.mu.Unlock()
		save()
		c.tick() // if the VPN is down right now, this gives the direct internet back
		return nil
	}

	c.setBusy("Включаю kill switch. В первый раз это занимает до пары минут")
	c.mu.Lock()
	fallback := c.fallback
	down := c.fails >= c.timing.FailThreshold
	c.mu.Unlock()
	if fallback {
		// Programs go back under sing-box first. The server is down, so there is nothing to wait for.
		if err := c.restartBox(boxNormal, false); err != nil {
			c.enterFallback()
			return UserError{err.Error()}
		}
	}
	r, err := c.plat.Firewall(FwEnable, set.ServerIP)
	if err == nil && !fallback && !down {
		if vpn, direct := c.checkRoutes(set); !vpn || !direct {
			err = fmt.Errorf("после включения трафик перестал проходить (через VPN: %s, напрямую: %s); скорее всего, мешает сторонний антивирус или брандмауэр", yesNo(vpn), yesNo(direct))
		}
	}
	if err != nil {
		if _, derr := c.plat.Firewall(FwDisable, ""); derr != nil {
			c.log.Printf("откат брандмауэра не удался: %v", derr)
		}
		if fallback {
			c.enterFallback()
		}
		c.log.Printf("kill switch не включился: %v", err)
		return userErr("Не удалось включить kill switch: %v. Брандмауэр возвращён, kill switch остался выключен.", err)
	}
	unlocked := false
	now := c.now()
	c.mu.Lock()
	c.locked = &unlocked
	c.st.OpenRules = append([]string{}, r.Open...)
	if fallback {
		c.fallback, c.backs = false, 0
		c.fails = c.timing.FailThreshold
	}
	c.mu.Unlock()
	c.nextIntegrity = now.Add(c.timing.Integrity)
	c.nextNarrow = now.Add(c.timing.Narrow)
	save()
	c.tick() // while the VPN is down, this applies the chosen mode at once
	return nil
}

// SetDrill stages an outage for the self-test, the way a real one looks from this computer:
// sing-box is restarted with an address nothing answers at. Everything else, from noticing the
// loss to closing the internet, is done by the watchdog as it would be for real.
func (c *Controller) SetDrill(on bool) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	set := c.getSettings()
	c.mu.Lock()
	running := c.drill
	c.mu.Unlock()
	if on == running {
		return nil
	}
	if !on {
		c.endDrill()
		return nil
	}
	if !set.Desired || !c.store.HasConfig() {
		return userErr("Учебный обрыв можно устроить только при включённом VPN.")
	}
	c.mu.Lock()
	c.drill = true
	c.drillUntil = c.now().Add(drillLimit)
	c.mu.Unlock()
	if err := c.restartBox(c.boxMode(), false); err != nil {
		c.mu.Lock()
		c.drill = false
		c.mu.Unlock()
		_ = c.restartBox(c.boxMode(), false)
		return UserError{err.Error()}
	}
	c.log.Printf("учебный обрыв: sing-box направлен на адрес, который не отвечает")
	return nil
}

// endDrill points sing-box back at the real server; the watchdog does the rest.
func (c *Controller) endDrill() {
	c.mu.Lock()
	c.drill = false
	c.mu.Unlock()
	if !c.getSettings().Desired {
		return
	}
	if err := c.restartBox(c.boxMode(), false); err != nil {
		c.log.Printf("после учебного обрыва sing-box не запустился: %v", err)
		return
	}
	c.log.Printf("учебный обрыв снят")
}

// SetRouting changes how traffic is divided: split on or off, and where everything without a rule goes.
func (c *Controller) SetRouting(split *bool, rest *string) error {
	if rest != nil && *rest != RestVPN && *rest != RestDirect {
		return userErr("Неизвестное направление: %s", *rest)
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.setRouting(split, rest)
}

func (c *Controller) setRouting(split *bool, rest *string) error {
	prev := c.getSettings()
	next := prev
	if split != nil {
		next.SplitOff = !*split
	}
	if rest != nil {
		next.RestDirect = *rest == RestDirect
	}
	if next.SplitOff == prev.SplitOff && next.RestDirect == prev.RestDirect {
		return nil
	}
	c.mu.Lock()
	c.settings.SplitOff, c.settings.RestDirect = next.SplitOff, next.RestDirect
	fallback := c.fallback || c.lockdown
	down := c.fails >= c.timing.FailThreshold
	c.mu.Unlock()
	revert := func() {
		c.mu.Lock()
		c.settings.SplitOff, c.settings.RestDirect = prev.SplitOff, prev.RestDirect
		c.mu.Unlock()
	}
	// While the VPN is down sing-box runs with a config of its own (no virtual adapter, or no direct
	// routes); the config for the new settings is written when the tunnel is given back to the programs.
	if c.store.HasConfig() && !fallback {
		if err := c.writeConfig(boxNormal); err != nil {
			revert()
			return UserError{err.Error()}
		}
	}
	if err := c.store.SaveSettings(next); err != nil {
		revert()
		return err
	}
	where := "в VPN"
	if next.RestDirect {
		where = "напрямую"
	}
	c.log.Printf("маршруты: раздельное туннелирование %s, всё остальное идёт %s", onOffF(!next.SplitOff), where)
	if !next.Desired || fallback || !c.store.HasConfig() {
		return nil
	}

	c.setBusy("Перестраиваю маршруты")
	defer c.setBusy("")
	c.plat.StopSingBox()
	c.rotateBoxLog()
	err := c.plat.StartSingBox(c.store.Dir)
	if err == nil && down {
		return nil // the VPN is down anyway: nothing to wait for, the watchdog goes on
	}
	var ip string
	if err == nil {
		ip, err = c.waitTunnel()
	}
	if err != nil {
		// the settings stay; the watchdog deals with a tunnel that does not come back
		c.mu.Lock()
		c.fails = c.timing.FailThreshold
		c.mu.Unlock()
		c.log.Printf("после смены маршрутов туннель не ответил: %v", err)
		c.tick()
		return nil
	}
	c.mu.Lock()
	c.st.VpnIP = ip
	c.fails = 0
	c.mu.Unlock()
	c.refreshDirectIP()
	return nil
}

func onOffF(v bool) string {
	if v {
		return "включено"
	}
	return "выключено"
}

// RenameConfig gives the loaded server a name of the user's choice.
func (c *Controller) RenameConfig(name string) (string, error) {
	var b strings.Builder
	for _, r := range name {
		if r >= 32 && r != 127 {
			b.WriteRune(r)
		}
	}
	clean := strings.TrimSpace(b.String())
	if clean == "" {
		return "", userErr("Имя не может быть пустым.")
	}
	if len([]rune(clean)) > 60 {
		clean = string([]rune(clean)[:60])
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if !c.store.HasConfig() {
		return "", userErr("Сначала загрузи конфиг сервера.")
	}
	c.mu.Lock()
	c.settings.ConfName = clean
	set := c.settings
	c.mu.Unlock()
	if err := c.store.SaveSettings(set); err != nil {
		return "", err
	}
	return clean, nil
}

// RoutesFile is what "save the rules to a file" writes and "load from a file" reads.
type RoutesFile struct {
	App     string              `json:"app"`
	Kind    string              `json:"kind"`
	Version int                 `json:"version"`
	Split   bool                `json:"split"`
	Rest    string              `json:"rest"`
	Lists   map[string][]string `json:"lists"`
}

func (c *Controller) ExportRoutes() RoutesFile {
	st := c.State()
	return RoutesFile{App: "Switchyard", Kind: "routes", Version: 1, Split: st.Split, Rest: st.Rest, Lists: c.Lists()}
}

// ImportRoutes replaces all four lists and the routing mode with the content of a saved file.
// Everything is checked first; the working files change only if the whole file is good.
func (c *Controller) ImportRoutes(text string) (map[string][]string, error) {
	var f struct {
		Kind    string              `json:"kind"`
		Version int                 `json:"version"`
		Split   *bool               `json:"split"`
		Rest    *string             `json:"rest"`
		Lists   map[string][]string `json:"lists"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(text, "\ufeff")), &f); err != nil || f.Lists == nil || (f.Kind != "" && f.Kind != "routes") {
		return nil, userErr("Это не файл правил Switchyard. Нужен файл, который сохранён кнопкой «Сохранить в файл».")
	}
	if f.Version > 1 {
		return nil, userErr("Файл сохранён более новой версией Switchyard. Обнови программу и загрузи его снова.")
	}
	if f.Rest != nil && *f.Rest != RestVPN && *f.Rest != RestDirect {
		return nil, userErr("В файле неизвестное направление для «всего остального»: %s", *f.Rest)
	}
	normalized := map[string][]string{}
	files := map[string][]byte{}
	for _, kind := range lists.Kinds {
		n, err := lists.Normalize(kind, f.Lists[kind])
		if err != nil {
			return nil, UserError{err.Error()}
		}
		data, err := lists.RuleSet(kind, n)
		if err != nil {
			return nil, UserError{err.Error()}
		}
		normalized[kind], files[kind] = n, data
	}
	for _, pair := range [][2]string{{lists.VPNApps, lists.Apps}, {lists.VPN, lists.Direct}} {
		seen := map[string]bool{}
		for _, e := range normalized[pair[0]] {
			seen[strings.ToLower(e)] = true
		}
		for _, e := range normalized[pair[1]] {
			if seen[strings.ToLower(e)] {
				return nil, userErr("«%s» в файле стоит сразу на обоих путях. Оставь его на одном и загрузи файл снова.", e)
			}
		}
	}

	c.opMu.Lock()
	defer c.opMu.Unlock()
	for _, kind := range lists.Kinds {
		if err := c.checkRules(kind, files[kind]); err != nil {
			return nil, err
		}
	}
	total := 0
	for _, kind := range lists.Kinds {
		if err := os.WriteFile(filepath.Join(c.store.Rules(), lists.FileName(kind)), files[kind], 0o644); err != nil {
			return nil, err
		}
		total += len(normalized[kind])
	}
	c.mu.Lock()
	c.lists = normalized
	c.mu.Unlock()
	if err := c.store.SaveLists(normalized); err != nil {
		return nil, err
	}
	c.log.Printf("правила загружены из файла, записей: %d", total)
	if err := c.setRouting(f.Split, f.Rest); err != nil {
		return nil, err
	}
	return c.Lists(), nil
}

// ---------------------------------------------------------------- the built-in lists of Russian sites and addresses

// GeoItem is one line of a built-in list.
type GeoItem struct {
	Value string `json:"value"`
	Type  string `json:"type"` // domain, suffix, keyword, regex, cidr
}

// GeoView is a page of a built-in list, filtered by the search text.
type GeoView struct {
	Kind    string    `json:"kind"`
	Total   int       `json:"total"`
	Found   int       `json:"found"`
	Items   []GeoItem `json:"items"`
	Asked   string    `json:"asked"` // the search text understood as a full name or address ("" if it is not one)
	Match   *GeoItem  `json:"match"` // the line that covers it, if any
	Updated int64     `json:"updated"`
}

type geoCache struct {
	mod   time.Time
	size  int64
	items []GeoItem
	nets  []netip.Prefix // for the address list, in the order of items
}

var geoFiles = map[string]string{"sites": "geosite-ru.srs", "ips": "geoip-ru.srs"}

func (c *Controller) loadGeo(kind string) (*geoCache, error) {
	name, ok := geoFiles[kind]
	if !ok {
		return nil, userErr("Неизвестный список: %s", kind)
	}
	src := filepath.Join(c.store.Rules(), name)
	st, err := os.Stat(src)
	if err != nil {
		return nil, userErr("Список ещё не готов: %v", err)
	}
	c.geoMu.Lock()
	defer c.geoMu.Unlock()
	if cached := c.geo[kind]; cached != nil && cached.mod.Equal(st.ModTime()) && cached.size == st.Size() {
		return cached, nil
	}
	tmp := filepath.Join(c.store.Dir, "view-"+name+".json")
	defer os.Remove(tmp)
	if out, err := c.plat.SingBox("rule-set", "decompile", "--output", tmp, src); err != nil {
		return nil, userErr("Не удалось прочитать список: %s", lastLines(out, 2))
	}
	data, err := os.ReadFile(tmp)
	if err != nil {
		return nil, userErr("Не удалось прочитать список: %v", err)
	}
	var doc struct {
		Rules []map[string]json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, userErr("Не удалось разобрать список: %v", err)
	}
	fresh := &geoCache{mod: st.ModTime(), size: st.Size()}
	for _, field := range [][2]string{{"domain", "domain"}, {"domain_suffix", "suffix"}, {"domain_keyword", "keyword"}, {"domain_regex", "regex"}, {"ip_cidr", "cidr"}} {
		var values []string
		for _, rule := range doc.Rules {
			raw, ok := rule[field[0]]
			if !ok {
				continue
			}
			var many []string
			var one string
			if json.Unmarshal(raw, &many) == nil {
				values = append(values, many...)
			} else if json.Unmarshal(raw, &one) == nil {
				values = append(values, one)
			}
		}
		if field[1] == "cidr" {
			nets := make([]netip.Prefix, 0, len(values))
			for _, v := range values {
				if p, err := netip.ParsePrefix(v); err == nil {
					nets = append(nets, p)
				}
			}
			sort.Slice(nets, func(i, j int) bool {
				if c := nets[i].Addr().Compare(nets[j].Addr()); c != 0 {
					return c < 0
				}
				return nets[i].Bits() < nets[j].Bits()
			})
			for _, p := range nets {
				fresh.items = append(fresh.items, GeoItem{Value: p.String(), Type: "cidr"})
			}
			fresh.nets = nets
			continue
		}
		sort.Strings(values)
		for _, v := range values {
			fresh.items = append(fresh.items, GeoItem{Value: v, Type: field[1]})
		}
	}
	if c.geo == nil {
		c.geo = map[string]*geoCache{}
	}
	c.geo[kind] = fresh
	return fresh, nil
}

// Geo returns the lines of a built-in list that contain the search text, and tells whether
// a full site name or address is covered by the list.
func (c *Controller) Geo(kind, query string, limit int) (*GeoView, error) {
	cache, err := c.loadGeo(kind)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := strings.ToLower(strings.TrimSpace(query))
	view := &GeoView{Kind: kind, Total: len(cache.items), Items: []GeoItem{}, Updated: cache.mod.Unix()}
	needle := q
	if kind == "sites" && q != "" {
		// search by what the list really holds: names of non-Latin zones are stored encoded
		if d, err := lists.NormalizeDomain(q); err == nil && strings.Contains(d, "xn--") {
			needle = d
		}
	}
	for _, it := range cache.items {
		if needle != "" && !strings.Contains(it.Value, needle) {
			continue
		}
		view.Found++
		if len(view.Items) < limit {
			view.Items = append(view.Items, it)
		}
	}
	if q == "" {
		return view, nil
	}
	if kind == "ips" {
		if addr, err := netip.ParseAddr(q); err == nil {
			view.Asked = addr.String()
			for i, p := range cache.nets {
				if p.Contains(addr) {
					view.Match = &cache.items[i]
					break
				}
			}
			// an address is never written inside a range as text: show the range that holds it
			if view.Match != nil && view.Found == 0 {
				view.Found, view.Items = 1, []GeoItem{*view.Match}
			}
		}
		return view, nil
	}
	if d, err := lists.NormalizeDomain(q); err == nil && strings.Contains(d, ".") {
		view.Asked = d
		for i, it := range cache.items {
			hit := false
			switch it.Type {
			case "domain":
				hit = d == it.Value
			case "suffix":
				bare := strings.TrimPrefix(it.Value, ".")
				hit = strings.HasSuffix(d, "."+bare) || (d == bare && !strings.HasPrefix(it.Value, "."))
			case "keyword":
				hit = strings.Contains(d, it.Value)
			case "regex":
				if re, err := regexp.Compile(it.Value); err == nil {
					hit = re.MatchString(d)
				}
			}
			if hit {
				view.Match = &cache.items[i]
				break
			}
		}
	}
	return view, nil
}

// ---------------------------------------------------------------- helpers

func yesNo(v bool) string {
	if v {
		return "да"
	}
	return "нет"
}

func lastLines(text string, n int) string {
	lines := []string{}
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, stripANSI(strings.TrimSpace(l)))
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if len(lines) == 0 {
		return "(нет вывода)"
	}
	return strings.Join(lines, "\n")
}

// stripANSI removes colour codes sing-box prints.
func stripANSI(s string) string {
	var b strings.Builder
	skip := false
	for _, r := range s {
		switch {
		case r == 0x1b:
			skip = true
		case skip:
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				skip = false
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func cleanName(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, `\`, "/"))
	var b strings.Builder
	for _, r := range name {
		if r >= 32 && r != 127 {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len([]rune(out)) > 80 {
		out = string([]rune(out)[:80])
	}
	if out == "" || out == "." || out == "/" {
		out = "конфиг"
	}
	return out
}

// SetClock replaces the clock and the sleep function (tests run without real waiting).
func (c *Controller) SetClock(now func() time.Time, sleep func(time.Duration)) {
	c.now, c.sleep = now, sleep
	c.log.now = now
}
