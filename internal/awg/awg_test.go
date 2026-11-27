package awg

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sample(t *testing.T) string {
	data, err := os.ReadFile("../../testdata/sample.conf")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseSample(t *testing.T) {
	c, err := Parse(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "203.0.113.10" || c.Port != 51820 || c.MTU != 1376 || c.Keepalive != 25 {
		t.Errorf("basic fields: %+v", c)
	}
	if c.AWGParams() != 12 {
		t.Errorf("AWGParams = %d, want 12", c.AWGParams())
	}
	if c.Headers["h1"] != "1197203412-1197203500" || c.Headers["h3"] != uint32(395011371) {
		t.Errorf("headers: %v", c.Headers)
	}
	if !strings.HasPrefix(c.Packets["i1"], "<r 2><b 0x") {
		t.Errorf("i1 must be kept exactly: %q", c.Packets["i1"])
	}
	if len(c.Warnings) != 0 {
		t.Errorf("warnings: %v", c.Warnings)
	}
}

func TestParseVariants(t *testing.T) {
	plain := "\ufeff[Interface]\r\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\nAddress = 10.0.0.2, fd00::2\r\nJ1 = 5\r\n\r\n[Peer]\r\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\r\nEndpoint = vpn.example.org:443\r\nPersistentKeepalive = 0\r\n[Peer]\r\nPublicKey = x\r\n"
	c, err := Parse(plain)
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "vpn.example.org" || c.Port != 443 || c.MTU != 1280 || c.Keepalive != 25 || c.AWGParams() != 0 {
		t.Errorf("fields: %+v", c)
	}
	if strings.Join(c.Addresses, ",") != "10.0.0.2/32,fd00::2/128" || !c.HasIPv6() {
		t.Errorf("addresses: %v", c.Addresses)
	}
	if len(c.Warnings) != 2 {
		t.Errorf("want 2 warnings (extra peer, unknown j1), got %v", c.Warnings)
	}
	v6 := strings.Replace(sample(t), "203.0.113.10:51820", "[2001:db8::1]:51820", 1)
	if c, err := Parse(v6); err != nil || c.Host != "2001:db8::1" {
		t.Errorf("ipv6 endpoint: %v %v", c, err)
	}
}

func TestParseErrors(t *testing.T) {
	s := sample(t)
	bad := map[string]string{
		"vpn link":      "vpn://AAAAabc",
		"garbage":       "hello world",
		"no peer":       "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n",
		"bad key":       strings.Replace(s, "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "PrivateKey = short", 1),
		"no endpoint":   strings.Replace(s, "Endpoint = 203.0.113.10:51820", "", 1),
		"bad port":      strings.Replace(s, ":51820", ":99999", 1),
		"bad number":    strings.Replace(s, "Jc = 4", "Jc = four", 1),
		"bad range":     strings.Replace(s, "H1 = 1197203412-1197203500", "H1 = 9-3", 1),
		"bad address":   strings.Replace(s, "Address = 10.8.1.5/32", "Address = 10.8.1.555/32", 1),
		"json injected": strings.Replace(s, "Address = 10.8.1.5/32", "Address = \"],\"x\":[\"", 1),
	}
	for name, text := range bad {
		if _, err := Parse(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBuildIsAcceptedBySingBox(t *testing.T) {
	c, err := Parse(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	data, err := c.Build(Options{ServerIP: "203.0.113.10"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	ep := cfg["endpoints"].([]any)[0].(map[string]any)
	if ep["i1"] != c.Packets["i1"] || ep["h1"] != "1197203412-1197203500" || ep["jc"] != float64(4) {
		t.Errorf("endpoint: %v", ep)
	}
	if _, err := c.Build(Options{ServerIP: "vpn.example.org"}); err == nil {
		t.Error("a host name must not be accepted as server address")
	}
	box := os.Getenv("SINGBOX")
	if box == "" {
		t.Skip("SINGBOX not set")
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "rules"), 0o755)
	for _, f := range []string{"direct-apps.json", "vpn-apps.json", "direct-domains.json", "vpn-domains.json"} {
		os.WriteFile(filepath.Join(dir, "rules", f), []byte(`{"version":3,"rules":[]}`), 0o644)
	}
	for _, f := range []string{"geosite-ru.srs", "geoip-ru.srs"} {
		b, err := os.ReadFile(filepath.Join("../../rules", f))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "rules", f), b, 0o644)
	}
	os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600)
	out, err := exec.Command(box, "check", "-c", filepath.Join(dir, "config.json"), "-D", dir).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check failed: %v\n%s", err, out)
	}
}

func TestRebuildKeepsServerAndRenewsRouting(t *testing.T) {
	c, _ := Parse(sample(t))
	fresh, _ := c.Build(Options{ServerIP: "203.0.113.10"})
	// a config as an older version made it: no vpn-apps, another interface name
	var old map[string]any
	json.Unmarshal(fresh, &old)
	route := old["route"].(map[string]any)
	route["rule_set"] = route["rule_set"].([]any)[2:]
	route["rules"] = route["rules"].([]any)[:4]
	old["inbounds"].([]any)[0].(map[string]any)["interface_name"] = "vpnkit-tun"
	oldBytes, _ := json.Marshal(old)

	rebuilt, err := Rebuild(oldBytes, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]any
	json.Unmarshal(fresh, &a)
	json.Unmarshal(rebuilt, &b)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Errorf("rebuilt config differs from a fresh one:\n%s\n%s", ja, jb)
	}
	if !strings.Contains(string(rebuilt), "1197203412-1197203500") || !strings.Contains(string(rebuilt), "395011371") {
		t.Error("AmneziaWG parameters lost")
	}
	if _, err := Rebuild([]byte(`{"endpoints":[]}`), Options{}); err == nil {
		t.Error("a config without a server accepted")
	}
}

// Every routing mode must produce a config the real sing-box accepts, and say what it promises.
func TestModes(t *testing.T) {
	c, _ := Parse(sample(t))
	base, err := c.Build(Options{ServerIP: "203.0.113.10", DirectSecret: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	type shape struct {
		Inbounds []map[string]any `json:"inbounds"`
		DNS      struct {
			Final string `json:"final"`
		} `json:"dns"`
		Route struct {
			Final string           `json:"final"`
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	sets := func(sh shape) string {
		var out []string
		for _, r := range sh.Route.Rules {
			if list, ok := r["rule_set"].([]any); ok {
				for _, v := range list {
					out = append(out, fmt.Sprint(v)+">"+fmt.Sprint(r["outbound"]))
				}
			}
		}
		return strings.Join(out, " ")
	}
	cases := []struct {
		name            string
		o               Options
		tun             bool
		final, dnsFinal string
		sets            string
	}{
		{"usual", Options{}, true, "awg", "dns-vpn", "direct-apps>direct vpn-apps>awg vpn-domains>awg direct-domains>direct geosite-ru>direct geoip-ru>direct"},
		{"no split", Options{NoSplit: true}, true, "awg", "dns-vpn", ""},
		{"rest direct", Options{RestDirect: true}, true, "direct", "dns-direct", "direct-apps>direct vpn-apps>awg vpn-domains>awg"},
		{"probe only", Options{ProbeOnly: true}, false, "direct", "dns-vpn", ""},
	}
	box := os.Getenv("SINGBOX")
	for _, tc := range cases {
		tc.o.DirectSecret = "s3cret"
		data, err := Rebuild(base, tc.o)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var sh shape
		if err := json.Unmarshal(data, &sh); err != nil {
			t.Fatal(err)
		}
		hasTun, direct := false, map[string]any(nil)
		for _, in := range sh.Inbounds {
			if in["type"] == "tun" {
				hasTun = true
			}
			if in["tag"] == "direct-in" {
				direct = in
			}
		}
		if hasTun != tc.tun || sh.Route.Final != tc.final || sh.DNS.Final != tc.dnsFinal || sets(sh) != tc.sets {
			t.Errorf("%s: tun=%v final=%s dns=%s sets=%q", tc.name, hasTun, sh.Route.Final, sh.DNS.Final, sets(sh))
		}
		if direct == nil || !strings.Contains(fmt.Sprint(direct["users"]), "s3cret") || direct["listen"] != "127.0.0.1" {
			t.Errorf("%s: the direct door must be local and closed with the password: %v", tc.name, direct)
		}
		// the probe always goes into the tunnel and the direct door always past it, whatever the mode
		if fmt.Sprint(sh.Route.Rules[2]["inbound"]) != "[probe-in]" || sh.Route.Rules[2]["outbound"] != "awg" ||
			fmt.Sprint(sh.Route.Rules[3]["inbound"]) != "[direct-in]" || sh.Route.Rules[3]["outbound"] != "direct" {
			t.Errorf("%s: service doors are misrouted: %v", tc.name, sh.Route.Rules[2:4])
		}
		if box == "" {
			continue
		}
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "rules"), 0o755)
		for _, f := range []string{"direct-apps.json", "vpn-apps.json", "direct-domains.json", "vpn-domains.json"} {
			os.WriteFile(filepath.Join(dir, "rules", f), []byte(`{"version":3,"rules":[]}`), 0o644)
		}
		for _, f := range []string{"geosite-ru.srs", "geoip-ru.srs"} {
			b, _ := os.ReadFile(filepath.Join("../../rules", f))
			os.WriteFile(filepath.Join(dir, "rules", f), b, 0o644)
		}
		os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600)
		if out, err := exec.Command(box, "check", "-c", filepath.Join(dir, "config.json"), "-D", dir).CombinedOutput(); err != nil {
			t.Errorf("%s: sing-box check failed: %v\n%s", tc.name, err, out)
		}
	}
	// the same options give the same bytes: the service relies on it to see that nothing changed
	a, _ := Rebuild(base, Options{RestDirect: true, DirectSecret: "x"})
	b, _ := Rebuild(a, Options{RestDirect: true, DirectSecret: "x"})
	if string(a) != string(b) {
		t.Error("Rebuild is not stable")
	}
}

func sample31(t *testing.T) string {
	data, err := os.ReadFile("../../testdata/sample31.conf")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// checkWithSingBox runs the real engine over a generated config, when one is at hand.
func checkWithSingBox(t *testing.T, data []byte) {
	t.Helper()
	box := os.Getenv("SINGBOX")
	if box == "" {
		t.Skip("SINGBOX not set")
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "rules"), 0o755)
	for _, f := range []string{"direct-apps.json", "vpn-apps.json", "direct-domains.json", "vpn-domains.json"} {
		os.WriteFile(filepath.Join(dir, "rules", f), []byte(`{"version":3,"rules":[]}`), 0o644)
	}
	for _, f := range []string{"geosite-ru.srs", "geoip-ru.srs"} {
		b, err := os.ReadFile(filepath.Join("../../rules", f))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "rules", f), b, 0o644)
	}
	os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600)
	if out, err := exec.Command(box, "check", "-c", filepath.Join(dir, "config.json"), "-D", dir).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check failed: %v\n%s", err, out)
	}
}

func TestAmneziaWG3(t *testing.T) {
	c, err := Parse(sample31(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.Generation() != 3 || len(c.Warnings) != 0 {
		t.Errorf("generation %d, warnings %v", c.Generation(), c.Warnings)
	}
	want := map[string]any{
		"header_protection_key":    "ZGVtby1oZWFkZXItcHJvdGVjdGlvbi1rZXktMDAwMDA=",
		"content_padding_addition": "10-100",
		"rekey_after_time":         "100-120",
		"rekey_timeout":            "3-7",
		"reject_after_time":        "150-180",
		"keepalive_timeout":        "5-15",
		"max_handshake_attempts":   "15-20",
		"random_trailers":          true,
		"disable_cookies":          true,
	}
	if len(c.Guard) != len(want) {
		t.Errorf("guard: %v", c.Guard)
	}
	for k, v := range want {
		if c.Guard[k] != v {
			t.Errorf("%s = %v, want %v", k, c.Guard[k], v)
		}
	}
	if c.KeepaliveSpan != "25-35" {
		t.Errorf("keepalive span: %q", c.KeepaliveSpan)
	}

	data, err := c.Build(Options{ServerIP: "203.0.113.30"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	json.Unmarshal(data, &cfg)
	ep := cfg["endpoints"].([]any)[0].(map[string]any)
	for k, v := range want {
		if ep[k] != v {
			t.Errorf("endpoint %s = %v, want %v", k, ep[k], v)
		}
	}
	if ka := ep["peers"].([]any)[0].(map[string]any)["persistent_keepalive_interval"]; ka != "25-35" {
		t.Errorf("keepalive in the endpoint: %v", ka)
	}

	// another mode, a drill address: the 3.x parameters must survive every rebuild
	rebuilt, err := Rebuild(data, Options{ServerIP: "192.0.2.1", NoSplit: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, piece := range []string{`"header_protection_key": "ZGVtby1oZWFkZXItcHJvdGVjdGlvbi1rZXktMDAwMDA="`, `"random_trailers": true`, `"rekey_timeout": "3-7"`, `"persistent_keepalive_interval": "25-35"`, `"address": "192.0.2.1"`} {
		if !strings.Contains(string(rebuilt), piece) {
			t.Errorf("rebuilt config lost %s", piece)
		}
	}
	checkWithSingBox(t, rebuilt)
	checkWithSingBox(t, data)
}

func TestAmneziaWG3Variants(t *testing.T) {
	s := sample31(t)
	// single numbers, switched-off mechanisms and other spellings of the switches
	loose := s
	for old, repl := range map[string]string{
		"ContentPaddingAddition = 10-100": "contentpaddingaddition = 64",
		"RekeyAfterTime = 100-120":        "RekeyAfterTime = 0",
		"RekeyTimeout = 3-7":              "RekeyTimeout = 0-0",
		"RejectAfterTime = 150-180":       "RejectAfterTime = off",
		"RandomTrailers = on":             "RandomTrailers = TRUE",
		"DisableCookies = on":             "DisableCookies = off\nAdvancedSecurity = on",
		"PersistentKeepalive = 25-35":     "PersistentKeepalive = 30",
	} {
		loose = strings.Replace(loose, old, repl, 1)
	}
	c, err := Parse(loose)
	if err != nil {
		t.Fatal(err)
	}
	if c.Guard["content_padding_addition"] != 64 || c.Guard["random_trailers"] != true {
		t.Errorf("guard: %v", c.Guard)
	}
	for _, off := range []string{"rekey_after_time", "rekey_timeout", "reject_after_time", "disable_cookies"} {
		if _, set := c.Guard[off]; set {
			t.Errorf("%s is switched off in the config and must not reach the engine", off)
		}
	}
	if c.Keepalive != 30 || c.KeepaliveSpan != "" || c.Generation() != 3 || len(c.Warnings) != 0 {
		t.Errorf("keepalive %d %q, generation %d, warnings %v", c.Keepalive, c.KeepaliveSpan, c.Generation(), c.Warnings)
	}
	data, err := c.Build(Options{ServerIP: "203.0.113.30"})
	if err != nil {
		t.Fatal(err)
	}

	bad := map[string]string{
		"header key":      strings.Replace(s, "HeaderProtectionKey = ZGVt", "HeaderProtectionKey = !!!!", 1),
		"short padding":   strings.Replace(s, "S4 = 12", "S4 = 8", 1),
		"missing padding": strings.Replace(s, "S3 = 40\n", "", 1),
		"reversed range":  strings.Replace(s, "RekeyTimeout = 3-7", "RekeyTimeout = 7-3", 1),
		"huge value":      strings.Replace(s, "KeepaliveTimeout = 5-15", "KeepaliveTimeout = 5-70000", 1),
		"words":           strings.Replace(s, "MaxHandshakeAttempts = 15-20", "MaxHandshakeAttempts = many", 1),
		"switch":          strings.Replace(s, "RandomTrailers = on", "RandomTrailers = maybe", 1),
		"keepalive":       strings.Replace(s, "PersistentKeepalive = 25-35", "PersistentKeepalive = 35-25", 1),
	}
	for name, text := range bad {
		if _, err := Parse(text); err == nil {
			t.Errorf("%s: config must be refused", name)
		}
	}

	// generations of the older configs are told apart too
	if old, _ := Parse(sample(t)); old.Generation() != 2 {
		t.Errorf("sample.conf: generation %d, want 2", old.Generation())
	}
	first := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2\nJc = 4\nJmin = 10\nJmax = 50\nS1 = 20\nS2 = 30\nH1 = 11\nH2 = 12\nH3 = 13\nH4 = 14\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\nEndpoint = 203.0.113.5:443\n"
	if c, err := Parse(first); err != nil || c.Generation() != 1 {
		t.Errorf("first generation: %v %v", c, err)
	}
	plain := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\nEndpoint = 203.0.113.5:443\n"
	if c, err := Parse(plain); err != nil || c.Generation() != 0 {
		t.Errorf("plain WireGuard: %v %v", c, err)
	}
	checkWithSingBox(t, data)
}
