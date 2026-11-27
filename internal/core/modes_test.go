package core_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"switchyard/internal/core"
	"switchyard/internal/fakeplat"
)

func (e *env) box() (running, tun bool, final string, sets int) {
	e.w.Do(func(w *fakeplat.World) { running, tun, final, sets = w.Running, w.BoxTun, w.BoxFinal, w.BoxSets })
	return
}

func (e *env) calls(name string) int { return count(e.w.CallLog(), name) }

// Kill switch off: nothing of ours in the firewall, and a dead VPN means direct internet.
func TestKillSwitchOff(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.SetKillSwitch(false); err != nil {
		t.Fatal(err)
	}
	e.want("the switch is remembered while disconnected", e.c.Store().LoadSettings().KillSwitchOff, true)
	e.want("nothing touched while disconnected", e.calls("fw:disable")+e.calls("fw:enable"), 0)
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	st := e.c.State()
	active, blocked, _ := e.fw()
	e.want("connected", st.Phase, core.PhaseOn)
	e.want("state says the kill switch is off", st.KillSwitch, false)
	e.want("firewall untouched", sp(active, blocked, e.calls("fw:enable")), "false false 0")
	e.want("the direct address is known", st.DirectIP, "95.31.1.2")

	// the server goes away
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = false })
	e.ticks(1)
	e.want("one failed probe is not a verdict", e.c.State().Phase, core.PhaseOn)
	e.ticks(1)
	st = e.c.State()
	running, tun, final, _ := e.box()
	e.want("traffic goes direct", st.Phase, core.PhaseFallback)
	e.want("sing-box keeps trying the server without capturing programs", sp(running, tun, final), "true false direct")
	e.want("no VPN address is shown", st.VpnIP, "")
	e.want("the firewall is still untouched", e.calls("fw:enable")+e.calls("fw:lock"), 0)
	e.ticks(3)
	e.want("stays direct while the server is down", e.c.State().Phase, core.PhaseFallback)

	// the server is back: two good answers in a row are needed
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = true })
	e.ticks(1)
	e.want("one good answer is not enough", e.c.State().Phase, core.PhaseFallback)
	e.ticks(1)
	st = e.c.State()
	_, tun, final, sets := e.box()
	e.want("back in the tunnel", sp(st.Phase, st.VpnIP), "on 198.51.100.7")
	e.want("programs are captured again", sp(tun, final, sets), "true awg 6")

	if err := e.c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	e.want("disconnect does not need the firewall", sp(e.c.State().Phase, e.calls("fw:suspend")), "off 0")
}

// The switch can be turned while connected, in any state of the VPN.
func TestKillSwitchToggleWhileConnected(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	active, blocked, _ := e.fw()
	e.want("on by default", sp(e.c.State().KillSwitch, active, blocked), "true true true")

	if err := e.c.SetKillSwitch(false); err != nil {
		t.Fatal(err)
	}
	active, blocked, lock := e.fw()
	e.want("off: the firewall is given back completely", sp(active, blocked, lock, e.c.State().Phase), "false false missing on")

	// VPN down, traffic direct; then the user wants the protection back
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = false })
	e.ticks(2)
	e.want("fallback", e.c.State().Phase, core.PhaseFallback)
	if err := e.c.SetKillSwitch(true); err != nil {
		t.Fatal(err)
	}
	active, blocked, lock = e.fw()
	_, tun, _, _ := e.box()
	e.want("on during an outage: strict mode closes everything at once", sp(e.c.State().Phase, active, blocked, lock, tun), "blocked true true locked true")
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = true })
	e.ticks(1)
	_, _, lock = e.fw()
	e.want("the VPN is back", sp(e.c.State().Phase, lock), "on open")

	// turning it off during an outage gives the direct internet back at once
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = false })
	e.ticks(2)
	e.want("blocked", e.c.State().Phase, core.PhaseBlocked)
	if err := e.c.SetKillSwitch(false); err != nil {
		t.Fatal(err)
	}
	active, _, _ = e.fw()
	_, tun, _, _ = e.box()
	e.want("off during an outage", sp(e.c.State().Phase, active, tun), "fallback false false")
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = true })
	e.ticks(2)
	e.want("and the tunnel returns by itself", e.c.State().Phase, core.PhaseOn)

	// a firewall that cannot be closed leaves the switch off
	e.w.Do(func(w *fakeplat.World) { w.EnableErr = errors.New("access denied") })
	err := e.c.SetKillSwitch(true)
	active, blocked, _ = e.fw()
	e.want("failure is reported", err != nil && strings.Contains(err.Error(), "остался выключен"), true)
	e.want("nothing is left half done", sp(e.c.State().KillSwitch, active, blocked, e.c.State().Phase), "false false false on")

	// traffic that stops after closing means a third party interferes: roll back
	e.w.Do(func(w *fakeplat.World) { w.EnableErr = nil; w.BreakWhenBlocked = true })
	err = e.c.SetKillSwitch(true)
	active, blocked, _ = e.fw()
	e.want("checked after enabling", err != nil && strings.Contains(err.Error(), "антивирус"), true)
	e.want("rolled back", sp(e.c.State().KillSwitch, active, blocked), "false false false")
}

func TestRoutingModes(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	yes, no, direct, vpn, bad := true, false, core.RestDirect, core.RestVPN, "sideways"
	final := func() string {
		var cfg struct {
			Route struct{ Final string }
		}
		raw, _ := os.ReadFile(filepath.Join(e.dir, "config.json"))
		json.Unmarshal(raw, &cfg)
		return cfg.Route.Final
	}

	// while disconnected only the config changes
	if err := e.c.SetRouting(nil, &direct); err != nil {
		t.Fatal(err)
	}
	running, _, _, _ := e.box()
	e.want("config rewritten, nothing started", sp(final(), running, e.c.State().Rest), "direct false direct")
	if err := e.c.SetRouting(nil, &bad); err == nil {
		t.Error("unknown direction accepted")
	}
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	_, tun, f, sets := e.box()
	e.want("everything else direct: only the user's lists are routed", sp(tun, f, sets), "true direct 3")
	e.want("no request is expected to prove the VPN path", e.c.State().Phase, core.PhaseOn)

	starts := 0
	e.w.Do(func(w *fakeplat.World) { starts = w.Starts })
	if err := e.c.SetRouting(&no, nil); err != nil {
		t.Fatal(err)
	}
	_, tun, f, sets = e.box()
	var after int
	e.w.Do(func(w *fakeplat.World) { after = w.Starts })
	active, blocked, _ := e.fw()
	e.want("split off: everything into the VPN, sing-box restarted", sp(tun, f, sets, after-starts), "true awg 0 1")
	e.want("the kill switch stays closed during the restart", sp(active, blocked, e.c.State().Phase, e.c.State().Split), "true true on false")
	e.want("no firewall call for a routing change", e.calls("fw:suspend")+e.calls("fw:disable"), 0)

	if err := e.c.SetRouting(&yes, &vpn); err != nil {
		t.Fatal(err)
	}
	_, _, f, sets = e.box()
	e.want("back to the usual split", sp(f, sets, e.c.State().Split, e.c.State().Rest), "awg 6 true vpn")
	set := e.c.Store().LoadSettings()
	e.want("saved", sp(set.SplitOff, set.RestDirect), "false false")

	// during an outage nothing is waited for
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = false })
	e.ticks(2)
	e.want("blocked", e.c.State().Phase, core.PhaseBlocked)
	before := e.clk.now()
	if err := e.c.SetRouting(nil, &direct); err != nil {
		t.Fatal(err)
	}
	e.want("no waiting for a dead server", e.clk.now().Sub(before).Seconds() < 5, true)
	_, _, lock := e.fw()
	e.want("still blocked", sp(e.c.State().Phase, lock), "blocked locked")
}

func TestExportImportRoutes(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	e.c.SetRoute("app", "cs2", "direct")
	e.c.SetRoute("site", "пример.рф", "vpn")
	direct := core.RestDirect
	e.c.SetRouting(nil, &direct)
	saved, _ := json.Marshal(e.c.ExportRoutes())

	// change everything, then load the file back
	vpn, no := core.RestVPN, false
	e.c.SetRouting(&no, &vpn)
	e.c.SetList("apps", nil)
	e.c.SetList("vpn", []string{"only.example"})
	got, err := e.c.ImportRoutes(string(saved))
	if err != nil {
		t.Fatal(err)
	}
	st := e.c.State()
	e.want("lists restored", sp(got["apps"], strings.Contains(strings.Join(got["vpn"], ","), "xn--e1afmkfd.xn--p1ai"), strings.Contains(strings.Join(got["vpn"], ","), "only.example")), "[cs2.exe] true false")
	e.want("mode restored", sp(st.Split, st.Rest), "true direct")
	rules, _ := os.ReadFile(filepath.Join(e.dir, "rules", "direct-apps.json"))
	e.want("rule files rewritten", strings.Contains(string(rules), "cs2"), true)
	e.want("saved for the next start", strings.Join(e.c.Store().LoadLists()["apps"], ","), "cs2.exe")

	// a file with a byte order mark, as Notepad saves it
	if _, err := e.c.ImportRoutes(string([]byte{0xEF, 0xBB, 0xBF}) + string(saved)); err != nil {
		t.Errorf("a file saved by Notepad must load: %v", err)
	}
	for name, text := range map[string]string{
		"not json":        "[Interface]\nPrivateKey = x",
		"another file":    `{"kind":"something","lists":{}}`,
		"no lists":        `{"app":"Switchyard","kind":"routes"}`,
		"newer version":   `{"kind":"routes","version":9,"lists":{}}`,
		"bad entry":       `{"kind":"routes","lists":{"apps":["a|b"]}}`,
		"both ways":       `{"kind":"routes","lists":{"vpn":["ya.ru"],"direct":["YA.ru"]}}`,
		"wrong direction": `{"kind":"routes","rest":"up","lists":{}}`,
	} {
		if _, err := e.c.ImportRoutes(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	e.want("a refused file changes nothing", strings.Join(e.c.Lists()["apps"], ","), "cs2.exe")
}

func TestGeoView(t *testing.T) {
	if os.Getenv("SINGBOX") == "" {
		t.Skip("SINGBOX not set")
	}
	e := newEnv(t, nil)
	all, err := e.c.Geo("sites", "", 50)
	if err != nil {
		t.Fatal(err)
	}
	e.want("a page, not the whole list", sp(all.Total > 1000, all.Found == all.Total, len(all.Items)), "true true 50")
	v, _ := e.c.Geo("sites", "https://VK.com/feed", 10)
	e.want("a full name gets a verdict", sp(v.Asked, v.Match != nil), "vk.com true")
	v, _ = e.c.Geo("sites", "sub.example.ru", 10)
	e.want("the whole .ru zone is in the list", sp(v.Match != nil && v.Match.Value == ".ru", v.Match != nil && v.Match.Type == "suffix"), "true true")
	v, _ = e.c.Geo("sites", "example.org", 10)
	e.want("a foreign site is not", sp(v.Asked, v.Match == nil), "example.org true")
	v, _ = e.c.Geo("sites", "пример.рф", 10)
	e.want("names in Cyrillic are understood", sp(v.Asked, v.Match != nil), "xn--e1afmkfd.xn--p1ai true")
	v, _ = e.c.Geo("sites", "yandex", 500)
	e.want("search by a part of the name", sp(v.Found > 3, v.Found < all.Total, v.Asked), "true true")

	ips, err := e.c.Geo("ips", "", 20)
	if err != nil {
		t.Fatal(err)
	}
	e.want("addresses", sp(ips.Total > 5000, len(ips.Items), ips.Items[0].Type), "true 20 cidr")
	v, _ = e.c.Geo("ips", "77.88.8.8", 10)
	e.want("a Russian address is covered", sp(v.Asked, v.Match != nil), "77.88.8.8 true")
	v, _ = e.c.Geo("ips", "1.1.1.1", 10)
	e.want("a foreign one is not", sp(v.Asked, v.Match == nil), "1.1.1.1 true")
	if _, err := e.c.Geo("secrets", "", 10); err == nil {
		t.Error("unknown list accepted")
	}
}

func TestRenameConfig(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.c.RenameConfig("x"); err == nil {
		t.Error("nothing to rename yet")
	}
	e.importSample()
	name, err := e.c.RenameConfig("  Дом / Амстердам\x07  ")
	e.want("renamed", sp(err, name, e.c.State().ConfName, e.c.Store().LoadSettings().ConfName), "<nil> Дом / Амстердам Дом / Амстердам Дом / Амстердам")
	if _, err := e.c.RenameConfig(" \t "); err == nil {
		t.Error("empty name accepted")
	}
	long, _ := e.c.RenameConfig(strings.Repeat("я", 200))
	e.want("long names are cut", len([]rune(long)), 60)
}

// The service stopped while traffic was going direct. On the next start the programs must be
// captured again: the config on disk is not trusted to match the settings.
func TestBootAfterFallback(t *testing.T) {
	first := newEnv(t, nil)
	first.importSample()
	first.c.SetKillSwitch(false)
	if err := first.c.Connect(); err != nil {
		t.Fatal(err)
	}
	first.w.Do(func(w *fakeplat.World) { w.TunnelUp = false })
	first.ticks(2)
	first.want("fallback", first.c.State().Phase, core.PhaseFallback)
	raw, _ := os.ReadFile(filepath.Join(first.dir, "config.json"))
	first.want("the config on disk has no virtual adapter", strings.Contains(string(raw), `"tun"`), false)
	first.c.Shutdown()

	e := newEnv(t, func(dir string, w *fakeplat.World) {
		for _, f := range []string{"config.json", "settings.json", "lists.json"} {
			b, _ := os.ReadFile(filepath.Join(first.dir, f))
			os.WriteFile(filepath.Join(dir, f), b, 0o600)
		}
	})
	raw, _ = os.ReadFile(filepath.Join(e.dir, "config.json"))
	e.want("rebuilt for the settings at start", strings.Contains(string(raw), `"tun"`), true)
	e.ticks(1)
	_, tun, _, _ := e.box()
	e.want("connected again with programs captured", sp(e.c.State().Phase, tun), "on true")
	e.want("the direct door has its password", strings.Contains(string(raw), e.c.Store().LoadSettings().Secret) && len(e.c.Store().LoadSettings().Secret) == 32, true)
}

func (e *env) directWorks() bool {
	return fakeplat.Net{W: e.w}.CheckURL(nil, "https://ya.ru")
}

// Strict mode must not depend on the firewall holding sing-box back: on Windows sing-box protects
// its own traffic, so the direct routes are closed inside sing-box itself.
func TestStrictClosesDirectRoutesInsideSingBox(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	var protected bool
	e.w.Do(func(w *fakeplat.World) { protected = w.BoxProtected })
	e.want("the imitation behaves like Windows", protected, true)
	e.want("direct traffic works while connected", e.directWorks(), true)

	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = false })
	e.ticks(2)
	_, tun, final, sets := e.box()
	_, _, lock := e.fw()
	e.want("blocked", e.c.State().Phase, core.PhaseBlocked)
	e.want("sing-box runs without a single direct route", sp(tun, final, sets), "true awg 0")
	e.want("the firewall rule is narrowed as well", lock, "locked")
	e.want("nothing gets out, whatever the firewall can do", e.directWorks(), false)
	e.ticks(3)
	_, _, _, sets = e.box()
	e.want("stays closed while the server is down", sp(e.c.State().Phase, sets, e.directWorks()), "blocked 0 false")

	// soft mode during the outage: direct routes come back, the rest waits
	if err := e.c.SetMode(core.ModeSoft); err != nil {
		t.Fatal(err)
	}
	_, _, final, sets = e.box()
	e.want("soft: the usual config again", sp(e.c.State().Phase, final, sets, e.directWorks()), "reconnecting awg 6 true")
	if err := e.c.SetMode(core.ModeStrict); err != nil {
		t.Fatal(err)
	}
	_, _, _, sets = e.box()
	e.want("strict again: closed at once", sp(e.c.State().Phase, sets, e.directWorks()), "blocked 0 false")

	// routing settings changed during the lock apply when the tunnel returns
	direct := core.RestDirect
	if err := e.c.SetRouting(nil, &direct); err != nil {
		t.Fatal(err)
	}
	_, _, final, sets = e.box()
	e.want("a routing change does not open anything during the lock", sp(final, sets, e.directWorks()), "awg 0 false")

	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = true })
	e.ticks(1)
	_, _, final, sets = e.box()
	_, _, lock = e.fw()
	e.want("the VPN is back: usual routes, with the new setting", sp(e.c.State().Phase, final, sets, lock, e.directWorks()), "on direct 3 open true")
}

// Right after the service starts the tunnel is given time: no restart of sing-box into the lock.
func TestBootGraceDoesNotLock(t *testing.T) {
	first := newEnv(t, nil)
	first.importSample()
	if err := first.c.Connect(); err != nil {
		t.Fatal(err)
	}
	first.c.Shutdown()
	e := newEnv(t, func(dir string, w *fakeplat.World) {
		for _, f := range []string{"config.json", "settings.json", "lists.json"} {
			b, _ := os.ReadFile(filepath.Join(first.dir, f))
			os.WriteFile(filepath.Join(dir, f), b, 0o600)
		}
		w.Active, w.Blocked, w.Lock = true, true, "open"
		w.TunnelUp = false
	})
	e.ticks(2)
	_, _, _, sets := e.box()
	e.want("still connecting, usual config", sp(e.c.State().Phase, sets), "connecting 6")
	e.ticks(6) // past the grace period
	_, _, _, sets = e.box()
	e.want("then closed for good", sp(e.c.State().Phase, sets), "blocked 0")
	e.w.Do(func(w *fakeplat.World) { w.TunnelUp = true })
	e.ticks(1)
	e.want("and open when the server answers", e.c.State().Phase, core.PhaseOn)
}

// The drill of the self-test: the server "dies" because sing-box is pointed at a dead address.
func TestDrill(t *testing.T) {
	e := newEnv(t, nil)
	e.importSample()
	if err := e.c.SetDrill(true); err == nil {
		t.Error("a drill without the VPN makes no sense")
	}
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	peer := func() string {
		raw, _ := os.ReadFile(filepath.Join(e.dir, "config.json"))
		var cfg struct {
			Endpoints []struct {
				Peers []struct{ Address string }
			}
		}
		json.Unmarshal(raw, &cfg)
		return cfg.Endpoints[0].Peers[0].Address
	}
	if err := e.c.SetDrill(true); err != nil {
		t.Fatal(err)
	}
	e.want("sing-box is pointed at a dead address", sp(peer(), e.c.State().Drill, e.c.State().Phase), "192.0.2.1 true on")
	e.ticks(2)
	e.want("the watchdog sees a real outage", sp(e.c.State().Phase, e.directWorks()), "blocked false")
	e.want("the lock config keeps the dead address", peer(), "192.0.2.1")
	e.want("the settings still name the real server", e.c.State().Server, "203.0.113.10:51820")
	if err := e.c.SetDrill(false); err != nil {
		t.Fatal(err)
	}
	e.want("the real address is back", sp(peer(), e.c.State().Drill), "203.0.113.10 false")
	e.ticks(1)
	e.want("and so is the VPN", sp(e.c.State().Phase, e.directWorks()), "on true")

	// with the kill switch off the drill ends in the direct internet
	e.c.SetKillSwitch(false)
	e.c.SetDrill(true)
	e.ticks(2)
	e.want("fallback during a drill", sp(e.c.State().Phase, peer()), "fallback 192.0.2.1")
	e.c.SetDrill(false)
	e.ticks(2)
	e.want("back in the tunnel", sp(e.c.State().Phase, peer()), "on 203.0.113.10")
	e.c.SetKillSwitch(true)

	// a drill nobody ended is ended by the service
	e.c.SetDrill(true)
	e.ticks(2)
	e.want("blocked", e.c.State().Phase, core.PhaseBlocked)
	e.ticks(40) // well past the limit
	e.want("the forgotten drill is over", sp(e.c.State().Drill, e.c.State().Phase, peer()), "false on 203.0.113.10")

	// a restart of the service heals the config too
	e.c.SetDrill(true)
	e.c.Shutdown()
	again := newEnv(t, func(dir string, w *fakeplat.World) {
		for _, f := range []string{"config.json", "settings.json", "lists.json"} {
			b, _ := os.ReadFile(filepath.Join(e.dir, f))
			os.WriteFile(filepath.Join(dir, f), b, 0o600)
		}
	})
	raw, _ := os.ReadFile(filepath.Join(again.dir, "config.json"))
	again.want("after a restart the config names the real server", strings.Contains(string(raw), "203.0.113.10") && !strings.Contains(string(raw), "192.0.2.1"), true)
}

// A config for AmneziaWG 3.1 keeps its extra parameters through every mode the service puts sing-box into.
func TestAmneziaWG3Config(t *testing.T) {
	e := newEnv(t, nil)
	text, err := os.ReadFile("../../testdata/sample31.conf")
	if err != nil {
		t.Fatal(err)
	}
	sum, err := e.c.ImportConfig("awg31.conf", string(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Warnings) != 0 {
		t.Errorf("warnings: %v", sum.Warnings)
	}
	st := e.c.State()
	e.want("awg flag", st.AWG, true)
	e.want("generation", st.AWGGen, 3)

	kept := func(when string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(e.dir, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, piece := range []string{`"header_protection_key"`, `"content_padding_addition": "10-100"`, `"random_trailers": true`, `"disable_cookies": true`, `"max_handshake_attempts": "15-20"`, `"persistent_keepalive_interval": "25-35"`} {
			if !strings.Contains(string(data), piece) {
				t.Errorf("%s: config.json lost %s", when, piece)
			}
		}
	}
	kept("after import")
	if err := e.c.Connect(); err != nil {
		t.Fatal(err)
	}
	e.want("phase", e.c.State().Phase, core.PhaseOn)
	kept("connected")
	rest := core.RestDirect
	if err := e.c.SetRouting(nil, &rest); err != nil {
		t.Fatal(err)
	}
	kept("reverse order")
	if err := e.c.SetDrill(true); err != nil {
		t.Fatal(err)
	}
	kept("drill")
	if err := e.c.SetDrill(false); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	kept("disconnected")

	// the plain sample is still told apart
	if _, err := e.c.ImportConfig("old.conf", sampleConf(t)); err != nil {
		t.Fatal(err)
	}
	e.want("generation of the older sample", e.c.State().AWGGen, 2)
}
