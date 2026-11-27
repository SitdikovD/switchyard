package core_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"switchyard/internal/awg"
	"switchyard/internal/core"
	"switchyard/internal/fakeplat"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) sleep(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	t   *testing.T
	w   *fakeplat.World
	c   *core.Controller
	clk *clock
	dir string
}

func sampleConf(t *testing.T) string {
	data, err := os.ReadFile("../../testdata/sample.conf")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// newEnv builds a controller over the imitation. The watchdog loop is not started by time:
// tests call Tick themselves (the real ticker period is set to an hour).
func newEnv(t *testing.T, prepare func(dir string, w *fakeplat.World)) *env {
	t.Helper()
	dir := t.TempDir()
	install := filepath.Join(dir, "install")
	data := filepath.Join(dir, "data")
	os.MkdirAll(filepath.Join(install, "rules"), 0o755)
	os.MkdirAll(data, 0o755)
	for _, f := range []string{"geosite-ru.srs", "geoip-ru.srs"} {
		b, err := os.ReadFile(filepath.Join("../../rules", f))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(install, "rules", f), b, 0o644)
	}
	w := fakeplat.NewWorld(install)
	w.BoxPath = os.Getenv("SINGBOX")
	if prepare != nil {
		prepare(data, w)
	}
	timing := core.DefaultTiming()
	timing.Tick = time.Hour
	clk := &clock{t: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	c := core.NewController(fakeplat.Platform{W: w}, fakeplat.Net{W: w}, data, "test", timing)
	c.SetClock(clk.now, clk.sleep)
	// the imitation looks at the config sing-box was started with
	w.ServerIP = func() string {
		var cfg struct {
			Endpoints []struct {
				Peers []struct{ Address string }
			}
		}
		raw, _ := os.ReadFile(filepath.Join(data, "config.json"))
		if json.Unmarshal(raw, &cfg) != nil || len(cfg.Endpoints) == 0 || len(cfg.Endpoints[0].Peers) == 0 {
			return ""
		}
		return cfg.Endpoints[0].Peers[0].Address
	}
	if err := c.Startup(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Shutdown)
	time.Sleep(20 * time.Millisecond) // the first tick of the loop
	return &env{t: t, w: w, c: c, clk: clk, dir: data}
}

func (e *env) importSample() {
	e.t.Helper()
	if _, err := e.c.ImportConfig("server.conf", sampleConf(e.t)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) ticks(n int) {
	for i := 0; i < n; i++ {
		e.clk.sleep(10 * time.Second)
		e.c.Tick()
	}
}

func (e *env) want(what string, got, want any) {
	e.t.Helper()
	if got != want {
		e.t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

func (e *env) fw() (active, blocked bool, lock string) {
	e.w.Do(func(w *fakeplat.World) { active, blocked, lock = w.Active, w.Blocked, w.Lock })
	return
}

func count(calls []string, name string) int {
	n := 0
	for _, c := range calls {
		if c == name {
			n++
		}
	}
	return n
}

func TestConnectAndDisconnect(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.c.Connect(); err == nil || !strings.Contains(err.Error(), "загрузи конфиг") {
		t.Fatalf("connect without config: %v", err)
	}
	e.importSample()
	st := e.c.State()
	e.want("server", st.Server, "203.0.113.10:51820")
	e.want("awg", st.AWG, true)
	e.want("phase before", st.Phase, core.PhaseOff)

	e.w.Do(func(w *fakeplat.World) { w.Pending = 312; w.OpenRules = []string{"Some Rule"} })
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	st = e.c.State()
	e.want("phase", st.Phase, core.PhaseOn)
	e.want("desired", st.Desired, true)
	e.want("vpn ip", st.VpnIP, "198.51.100.7")
	e.want("direct ip", st.DirectIP, "95.31.1.2")
	e.want("busy cleared", st.Busy, "")
	e.want("open rules reported", strings.Join(st.OpenRules, ","), "Some Rule")
	active, blocked, lock := e.fw()
	e.want("firewall", [3]any{active, blocked, lock}, [3]any{true, true, "open"})
	calls := strings.Join(e.w.CallLog(), " ")
	if !strings.Contains(calls, "box:start fw:enable") {
		t.Errorf("the kill switch must be enabled only after the tunnel is up: %s", calls)
	}
	if core.NewController(fakeplat.Platform{W: e.w}, fakeplat.Net{W: e.w}, e.dir, "x", core.DefaultTiming()).Store().LoadSettings().Desired != true {
		t.Error("desired state was not saved")
	}
	if err := e.c.Connect(); err != nil {
		t.Errorf("second connect must be a no-op: %v", err)
	}

	if err := e.c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	st = e.c.State()
	e.want("phase after disconnect", st.Phase, core.PhaseOff)
	e.want("desired after disconnect", st.Desired, false)
	active, blocked, _ = e.fw()
	e.want("after disconnect: rules stay, block lifted", [2]bool{active, blocked}, [2]bool{true, false})
	e.want("sing-box stopped", fakeplat.Platform{W: e.w}.SingBoxRunning(), false)
	e.ticks(3)
	e.want("watchdog leaves a disconnected VPN alone", fakeplat.Platform{W: e.w}.SingBoxRunning(), false)

	// second connect is a resume: suspend on failure, not a full removal
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	e.want("reconnected", e.c.State().Phase, core.PhaseOn)
}

func TestConnectFailuresRollBack(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(w *fakeplat.World)
		message string
	}{
		{"server does not answer", func(w *fakeplat.World) { w.TunnelUp = false }, "Сервер не отвечает"},
		{"sing-box exits", func(w *fakeplat.World) { w.ExitAfterStart = true }, "сразу завершился"},
		{"sing-box cannot start", func(w *fakeplat.World) { w.StartErr = errors.New("access denied") }, "не запустился"},
		{"tun does not work", func(w *fakeplat.World) { w.TunBroken = true }, "не попадают"},
		{"dns or direct route broken", func(w *fakeplat.World) { w.DirectBroken = true }, "DNS"},
		{"enabling the kill switch fails", func(w *fakeplat.World) { w.EnableErr = errors.New("mpssvc is not running") }, "Не удалось включить kill switch"},
		{"traffic stops after the kill switch", func(w *fakeplat.World) { w.BreakWhenBlocked = true }, "перестал проходить"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.importSample()
			e.w.Do(tc.prepare)
			err := e.c.Connect()
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.message)
			}
			st := e.c.State()
			e.want("phase", st.Phase, core.PhaseOff)
			e.want("desired", st.Desired, false)
			e.want("error is shown", st.LastError, err.Error())
			active, blocked, _ := e.fw()
			e.want("firewall untouched or fully restored", [2]bool{active, blocked}, [2]bool{false, false})
			e.want("sing-box stopped", fakeplat.Platform{W: e.w}.SingBoxRunning(), false)
		})
	}
}

func TestFailedResumeOnlySuspends(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	e.w.Do(func(w *fakeplat.World) { w.BreakWhenBlocked = true })
	if err := e.c.Connect(); err == nil {
		t.Fatal("expected failure")
	}
	active, blocked, _ := e.fw()
	e.want("rules kept, block lifted", [2]bool{active, blocked}, [2]bool{true, false})
	e.want("no full removal", count(e.w.CallLog(), "fw:disable"), 0)
}

func TestWatchdogStrict(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	e.ticks(2)
	e.want("steady", e.c.State().Phase, core.PhaseOn)

	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = false })
	e.ticks(1)
	_, _, lock := e.fw()
	e.want("one failed probe does not lock yet", lock, "open")
	e.want("phase after one failure", e.c.State().Phase, core.PhaseOn)
	e.ticks(1)
	_, blocked, lock := e.fw()
	e.want("locked after two failures", lock, "locked")
	e.want("still blocked by default", blocked, true)
	e.want("phase", e.c.State().Phase, core.PhaseBlocked)

	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = true })
	e.ticks(1)
	_, _, lock = e.fw()
	e.want("unlocked when the VPN is back", lock, "open")
	e.want("phase", e.c.State().Phase, core.PhaseOn)

	// sing-box crashes
	e.w.Do(func(w *fakeplat.World) { w.Running = false })
	before := 0
	e.w.Do(func(w *fakeplat.World) { before = w.Starts })
	e.ticks(1)
	after := 0
	e.w.Do(func(w *fakeplat.World) { after = w.Starts })
	e.want("sing-box restarted", after, before+1)

	// somebody resets the firewall
	e.w.Do(func(w *fakeplat.World) { w.Blocked = false })
	e.clk.sleep(3 * time.Minute)
	e.c.Tick()
	_, blocked, _ = e.fw()
	e.want("kill switch restored", blocked, true)

	// a program adds its own allow rule
	e.w.Do(func(w *fakeplat.World) { w.Pending = 2 })
	e.clk.sleep(11 * time.Minute)
	e.c.Tick()
	pending := -1
	e.w.Do(func(w *fakeplat.World) { pending = w.Pending })
	e.want("new rules narrowed", pending, 0)

	log, _ := os.ReadFile(filepath.Join(e.dir, "switchyard.log"))
	for _, s := range []string{"ВКЛЮЧЕНА полная блокировка", "блокировка снята", "sing-box не запущен", "kill switch восстановлен", "закрыто новых разрешающих правил: 2"} {
		if !strings.Contains(string(log), s) {
			t.Errorf("log lacks %q", s)
		}
	}
}

func TestWatchdogSoftAndModeSwitch(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.SetMode("soft"); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = false })
	e.ticks(3)
	_, blocked, lock := e.fw()
	e.want("soft: no lock", lock, "open")
	e.want("soft: default block stays", blocked, true)
	e.want("soft phase", e.c.State().Phase, core.PhaseReconnecting)

	if err := e.c.SetMode("strict"); err != nil {
		t.Fatal(err)
	}
	_, _, lock = e.fw()
	e.want("switch to strict while down locks at once", lock, "locked")
	e.want("phase", e.c.State().Phase, core.PhaseBlocked)
	if err := e.c.SetMode("soft"); err != nil {
		t.Fatal(err)
	}
	_, _, lock = e.fw()
	e.want("switch to soft unlocks at once", lock, "open")
	if err := e.c.SetMode("whatever"); err == nil {
		t.Error("bad mode accepted")
	}
}

func TestDisconnectFailsSafely(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	e.w.Do(func(w *fakeplat.World) { w.SuspendErr = errors.New("access denied") })
	if err := e.c.Disconnect(); err == nil {
		t.Fatal("expected failure")
	}
	st := e.c.State()
	e.want("still connected", st.Phase, core.PhaseOn)
	e.want("still desired", st.Desired, true)
	e.want("sing-box still running", fakeplat.Platform{W: e.w}.SingBoxRunning(), true)
}

func TestBootWhileConnected(t *testing.T) {
	var first *env
	first = newEnv(t, nil)
	first.importSample()
	if err := first.c.Connect(); err != nil {
		t.Fatal(err)
	}
	// "reboot": a new controller over the same data; sing-box is gone, the block persists, the rule was left locked
	first.c.Shutdown()
	first.w.Do(func(w *fakeplat.World) { w.Running = false; w.Lock = "locked"; w.TunnelUp = false })
	timing := core.DefaultTiming()
	timing.Tick = time.Hour
	c := core.NewController(fakeplat.Platform{W: first.w}, fakeplat.Net{W: first.w}, first.dir, "test", timing)
	c.SetClock(first.clk.now, first.clk.sleep)
	if err := c.Startup(); err != nil {
		t.Fatal(err)
	}
	defer c.Shutdown()
	time.Sleep(20 * time.Millisecond)
	e := &env{t: t, w: first.w, c: c, clk: first.clk, dir: first.dir}
	e.want("phase right after boot", c.State().Phase, core.PhaseConnecting)
	e.want("sing-box started by the watchdog", fakeplat.Platform{W: e.w}.SingBoxRunning(), true)
	_, blocked, lock := e.fw()
	e.want("blocked from the first second", blocked, true)
	e.want("strict: locked until the tunnel answers", lock, "locked")
	e.ticks(8)
	e.want("after the grace period it is shown as blocked", c.State().Phase, core.PhaseBlocked)
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = true })
	e.ticks(1)
	_, _, lock = e.fw()
	e.want("unlocked", lock, "open")
	e.want("phase", c.State().Phase, core.PhaseOn)
}

func TestBootWhileOffLiftsLeftoverBlock(t *testing.T) {
	e := newEnv(t, func(dir string, w *fakeplat.World) { w.Active, w.Blocked, w.Lock = true, true, "open" })
	_, blocked, _ := e.fw()
	e.want("off must mean the internet works", blocked, false)
	e.want("phase", e.c.State().Phase, core.PhaseOff)
}

func TestImportConfig(t *testing.T) {
	e := newEnv(t, nil)
	for name, text := range map[string]string{"link": "vpn://abc", "garbage": "hello"} {
		if _, err := e.c.ImportConfig(name, text); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	e.want("no config after bad imports", e.c.State().HasConfig, false)

	named := strings.Replace(sampleConf(t), "203.0.113.10:51820", "vpn.example.org:51820", 1)
	if _, err := e.c.ImportConfig("x.conf", named); err == nil || !strings.Contains(err.Error(), "IP-адрес") {
		t.Errorf("unresolvable host: %v", err)
	}
	e.w.Do(func(w *fakeplat.World) { w.Hosts["vpn.example.org"] = "203.0.113.44" })
	sum, err := e.c.ImportConfig(`C:\Users\me\Downloads\my server.conf`, named)
	if err != nil {
		t.Fatal(err)
	}
	e.want("server from resolved name", sum.Server, "203.0.113.44:51820")
	e.want("warning about the name", len(sum.Warnings), 1)
	st := e.c.State()
	e.want("conf name is only the file name", st.ConfName, "my server.conf")
	e.want("host kept", st.ServerHost, "vpn.example.org")
	cfg, _ := os.ReadFile(filepath.Join(e.dir, "config.json"))
	if !strings.Contains(string(cfg), `"203.0.113.44"`) || strings.Contains(string(cfg), "vpn.example.org") {
		t.Error("config must contain the resolved address, not the name")
	}
	state, _ := os.ReadFile(filepath.Join(e.dir, "settings.json"))
	if strings.Contains(string(state), "AAAAAAAA") {
		t.Error("keys must not be copied into settings")
	}

	if err := e.c.RemoveConfig(); err != nil {
		t.Fatal(err)
	}
	e.want("removed", e.c.State().HasConfig, false)
	e.want("server cleared", e.c.State().Server, "")
}

func TestSwitchServerWhileConnected(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(e.dir, "config.json"))
	callsBefore := len(e.w.CallLog())

	// a dead server: the previous config must come back, the kill switch must never be lifted
	dead := strings.Replace(sampleConf(t), "203.0.113.10", "203.0.113.99", 1)
	e.w.Do(func(w *fakeplat.World) { w.DeadServers["203.0.113.99"] = true })
	_, err := e.c.ImportConfig("dead.conf", dead)
	if err == nil || !strings.Contains(err.Error(), "Возвращён прежний конфиг") {
		t.Fatalf("error = %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(e.dir, "config.json"))
	e.want("previous config restored", string(after) == string(before), true)
	e.want("settings still point at the old server", e.c.State().Server, "203.0.113.10:51820")
	e.want("sing-box running again", fakeplat.Platform{W: e.w}.SingBoxRunning(), true)
	_, blocked, _ := e.fw()
	e.want("kill switch stayed on", blocked, true)
	e.ticks(1)
	e.want("back on the old server", e.c.State().Phase, core.PhaseOn)

	// a live server
	live := strings.Replace(sampleConf(t), "203.0.113.10", "203.0.113.77", 1)
	sum, err := e.c.ImportConfig("live.conf", live)
	if err != nil {
		t.Fatal(err)
	}
	e.want("switched", sum.Server, "203.0.113.77:51820")
	e.want("state shows the new server", e.c.State().Server, "203.0.113.77:51820")
	e.want("phase", e.c.State().Phase, core.PhaseOn)
	for _, call := range e.w.CallLog()[callsBefore:] {
		if call == "fw:suspend" || call == "fw:disable" {
			t.Errorf("the kill switch was lifted during a server switch: %s", call)
		}
	}
	if err := e.c.RemoveConfig(); err == nil {
		t.Error("config removed while connected")
	}
}

func TestLists(t *testing.T) {
	e := newEnv(t, nil)
	l := e.c.Lists()
	e.want("default apps empty", len(l["apps"]), 0)
	if len(l["vpn"]) < 10 {
		t.Errorf("default vpn list too short: %v", l["vpn"])
	}
	out, err := e.c.SetList("apps", []string{"cs2", `D:\Games`, "CS2.exe"})
	if err != nil {
		t.Fatal(err)
	}
	e.want("normalized", strings.Join(out, "|"), `cs2.exe|D:\Games\`)
	rules, _ := os.ReadFile(filepath.Join(e.dir, "rules", "direct-apps.json"))
	if !strings.Contains(string(rules), `(?i)\\\\cs2\\.exe$`) {
		t.Errorf("rule file: %s", rules)
	}
	if _, err := e.c.SetList("apps", []string{"ok.exe", "bad|name"}); err == nil {
		t.Error("bad entry accepted")
	}
	again, _ := os.ReadFile(filepath.Join(e.dir, "rules", "direct-apps.json"))
	e.want("working file unchanged after a rejected list", string(again) == string(rules), true)
	if _, err := e.c.SetList("nope", nil); err == nil {
		t.Error("unknown list accepted")
	}
	if _, err := e.c.SetList("vpn", []string{"Пример.рф", "https://example.org/x"}); err != nil {
		t.Fatal(err)
	}
	e.want("saved lists survive a restart", strings.Join(e.c.Store().LoadLists()["vpn"], ","), "xn--e1afmkfd.xn--p1ai,example.org")
	if _, err := e.c.SetList("apps", []string{}); err != nil {
		t.Fatal(err)
	}
	e.want("an emptied list stays empty after a restart", len(e.c.Store().LoadLists()["apps"]), 0)

	procs, err := e.c.Processes()
	if err != nil || len(procs) == 0 {
		t.Fatal(procs, err)
	}
	e.c.SetList("apps", []string{"STEAM.EXE"})
	procs, _ = e.c.Processes()
	for _, p := range procs {
		want := ""
		if p.Name == "steam.exe" {
			want = "direct"
		}
		e.want("track mark for "+p.Name, p.Track, want)
	}

	// one rule = what goes where; moving a rule takes it off the other track
	all, err := e.c.SetRoute("auto", "Discord", "vpn")
	if err != nil {
		t.Fatal(err)
	}
	e.want("program guessed and sent through the VPN", strings.Join(all["vpnapps"], ","), "Discord.exe")
	all, _ = e.c.SetRoute("auto", "discord.exe", "direct")
	e.want("moved to direct", strings.Join(all["apps"], ","), "STEAM.EXE,discord.exe")
	e.want("gone from the VPN track", len(all["vpnapps"]), 0)
	all, _ = e.c.SetRoute("auto", "https://Rutracker.org/forum", "vpn")
	if !strings.Contains(strings.Join(all["vpn"], ","), "rutracker.org") {
		t.Errorf("site not added: %v", all["vpn"])
	}
	all, _ = e.c.SetRoute("site", "rutracker.org", "direct")
	if strings.Contains(strings.Join(all["vpn"], ","), "rutracker.org") || !strings.Contains(strings.Join(all["direct"], ","), "rutracker.org") {
		t.Errorf("site not moved: vpn=%v direct=%v", all["vpn"], all["direct"])
	}
	all, _ = e.c.SetRoute("site", "RUTRACKER.org", "none")
	if strings.Contains(strings.Join(all["direct"], ","), "rutracker.org") {
		t.Errorf("site not removed: %v", all["direct"])
	}
	if _, err := e.c.SetRoute("auto", "bad|name", "vpn"); err == nil {
		t.Error("bad rule accepted")
	}
	if _, err := e.c.SetRoute("auto", "x.exe", "sideways"); err == nil {
		t.Error("bad track accepted")
	}
	procs, _ = e.c.Processes()
	for _, p := range procs {
		if p.Name == "Discord.exe" {
			e.want("Discord marked direct", p.Track, "direct")
		}
	}
	rules, _ = os.ReadFile(filepath.Join(e.dir, "rules", "vpn-apps.json"))
	e.want("vpn-apps rule file is valid and empty again", strings.Contains(string(rules), `"rules": []`), true)
}

func TestUpdateGeo(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.UpdateGeo(); err == nil {
		t.Error("geo update while disconnected must be refused")
	}
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile("../../rules/geoip-ru.srs")
	goodSite, _ := os.ReadFile("../../rules/geosite-ru.srs")
	site := "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs"
	ip := "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs"
	target := filepath.Join(e.dir, "rules", "geoip-ru.srs")
	os.WriteFile(target, []byte("stale"), 0o644)

	e.w.Do(func(w *fakeplat.World) { w.Files[site] = goodSite; w.Files[ip] = make([]byte, 5000) })
	if err := e.c.UpdateGeo(); err == nil || !strings.Contains(err.Error(), "оставлен прежний") {
		t.Errorf("garbage must be rejected: %v", err)
	}
	got, _ := os.ReadFile(target)
	e.want("working file kept", string(got), "stale")

	e.w.Do(func(w *fakeplat.World) { w.Files[ip] = good })
	if err := e.c.UpdateGeo(); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(target)
	e.want("replaced", len(got), len(good))
	left, _ := filepath.Glob(filepath.Join(e.dir, "rules", "new-*"))
	e.want("no temporary files left", len(left), 0)
}

func TestMigrationFromPreviousProgram(t *testing.T) {
	// the previous program: connected, with its own lists and a config of the older kind
	old := newEnv(t, nil)
	old.importSample()
	if err := old.c.Connect(); err != nil {
		t.Fatal(err)
	}
	old.c.SetList("apps", []string{"cs2.exe"})
	raw, _ := os.ReadFile(filepath.Join(old.dir, "config.json"))
	legacy := strings.Replace(strings.Replace(string(raw), `"vpn-apps"`, `"direct-apps"`, -1), "switchyard-tun", "vpnkit-tun", 1)
	os.WriteFile(filepath.Join(old.dir, "config.json"), []byte(legacy), 0o600)
	old.c.Shutdown()

	var moved bool
	e := newEnv(t, func(dir string, w *fakeplat.World) {
		var err error
		moved, err = core.MigrateFrom(old.dir, dir)
		if err != nil {
			t.Fatal(err)
		}
	})
	e.want("migrated", moved, true)
	st := e.c.State()
	e.want("config came over", st.HasConfig, true)
	e.want("server came over", st.Server, "203.0.113.10:51820")
	e.want("starts switched off", st.Desired, false)
	e.want("lists came over", strings.Join(e.c.Lists()["apps"], ","), "cs2.exe")
	cfg, _ := os.ReadFile(filepath.Join(e.dir, "config.json"))
	e.want("routing part rebuilt on first start", strings.Contains(string(cfg), "vpn-apps.json") && strings.Contains(string(cfg), "switchyard-tun"), true)
	e.want("template version stored", e.c.Store().LoadSettings().Template, awg.TemplateVersion)
	if err := e.c.Connect(); err != nil {
		t.Fatalf("the migrated config must work: %v", err)
	}
	again, _ := core.MigrateFrom(old.dir, e.dir)
	e.want("a second migration does nothing", again, false)
}
