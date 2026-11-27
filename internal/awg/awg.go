// Package awg turns a WireGuard / AmneziaWG client config (.conf) into a sing-box configuration.
package awg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	TunV4     = "172.19.0.1"
	TunV6     = "fdfe:dcba:9876::1"
	ProbePort = 2081
	// DirectPort is the local SOCKS that always goes past the VPN (see template).
	DirectPort = 2082
	DirectUser = "switchyard"
)

// Conf is a parsed client config. Keys never leave this package except inside the generated config.
type Conf struct {
	PrivateKey    string
	Addresses     []string
	MTU           int
	PublicKey     string
	PresharedKey  string
	Host          string // endpoint host as written: IP or name
	Port          int
	Keepalive     int
	KeepaliveSpan string            // "a-b" when the config gives a range (AmneziaWG 3); it wins over Keepalive
	Numbers       map[string]uint32 // jc jmin jmax s1..s4
	Headers       map[string]any    // h1..h4: uint32 or "a-b"
	Packets       map[string]string // i1..i5
	Guard         map[string]any    // AmneziaWG 3, under sing-box-lx names: header key, padding and timings (int or "a-b"), switches (true)
	Warnings      []string
}

// AWGParams reports how many AmneziaWG obfuscation parameters the config carries (0 = plain WireGuard).
func (c *Conf) AWGParams() int {
	return len(c.Numbers) + len(c.Headers) + len(c.Packets) + len(c.Guard)
}

// Generation tells which AmneziaWG the config is written for: 0 is plain WireGuard,
// 2 has the wider padding or ranged headers, 3 has header protection, ranged timings or the other 3.x switches.
func (c *Conf) Generation() int {
	if len(c.Guard) > 0 || c.KeepaliveSpan != "" {
		return 3
	}
	if _, ok := c.Numbers["s3"]; ok {
		return 2
	}
	if _, ok := c.Numbers["s4"]; ok {
		return 2
	}
	for _, v := range c.Headers {
		if _, ranged := v.(string); ranged {
			return 2
		}
	}
	if c.AWGParams() > 0 {
		return 1
	}
	return 0
}

func (c *Conf) HasIPv6() bool {
	for _, a := range c.Addresses {
		if strings.Contains(a, ":") {
			return true
		}
	}
	return false
}

var (
	sectionRe = regexp.MustCompile(`^\[(\w+)\]$`)
	rangeRe   = regexp.MustCompile(`^(\d+)\s*-\s*(\d+)$`)
	keyRe     = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)
)

var knownInterface = map[string]bool{
	"privatekey": true, "address": true, "dns": true, "mtu": true, "listenport": true,
	"jc": true, "jmin": true, "jmax": true, "s1": true, "s2": true, "s3": true, "s4": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "i1": true, "i2": true, "i3": true, "i4": true, "i5": true,
	"table": true, "preup": true, "postup": true, "predown": true, "postdown": true, "saveconfig": true, "fwmark": true,
	"headerprotectionkey": true, "contentpaddingaddition": true, "randomtrailers": true, "disablecookies": true,
	"rekeyaftertime": true, "rekeytimeout": true, "rejectaftertime": true, "keepalivetimeout": true, "maxhandshakeattempts": true,
	"advancedsecurity": true, // a server-side knob, the client has no use for it
}

// AmneziaWG 3 parameters that take a number or a range: the name in a .conf and the name sing-box-lx knows.
var spanKeys = [][2]string{
	{"ContentPaddingAddition", "content_padding_addition"},
	{"RekeyAfterTime", "rekey_after_time"},
	{"RekeyTimeout", "rekey_timeout"},
	{"RejectAfterTime", "reject_after_time"},
	{"KeepaliveTimeout", "keepalive_timeout"},
	{"MaxHandshakeAttempts", "max_handshake_attempts"},
}

// AmneziaWG 3 switches.
var switchKeys = [][2]string{{"RandomTrailers", "random_trailers"}, {"DisableCookies", "disable_cookies"}}

// span reads "N" or "N-M" within 0..65535. on=false means the mechanism is off: 0, 0-0 or off.
func span(name, v string) (val any, on bool, err error) {
	if strings.EqualFold(v, "off") {
		return nil, false, nil
	}
	if n, e := strconv.ParseUint(v, 10, 16); e == nil {
		return int(n), n > 0, nil
	}
	m := rangeRe.FindStringSubmatch(v)
	if m == nil {
		return nil, false, fmt.Errorf("параметр %s должен быть числом или диапазоном вида 10-100 (не больше 65535), а в конфиге: %s", name, v)
	}
	a, errA := strconv.ParseUint(m[1], 10, 16)
	b, errB := strconv.ParseUint(m[2], 10, 16)
	if errA != nil || errB != nil || a > b {
		return nil, false, fmt.Errorf("неверный диапазон в параметре %s: %s", name, v)
	}
	return m[1] + "-" + m[2], b > 0, nil
}

func onOff(name, v string) (bool, error) {
	switch strings.ToLower(v) {
	case "on", "true", "yes", "1":
		return true, nil
	case "off", "false", "no", "0":
		return false, nil
	}
	return false, fmt.Errorf("параметр %s должен быть on или off, а в конфиге: %s", name, v)
}

// Parse reads the text of a .conf file. Errors are written for the person looking at the app window.
func Parse(text string) (*Conf, error) {
	text = strings.TrimPrefix(text, "\ufeff")
	if strings.HasPrefix(strings.TrimSpace(text), "vpn://") {
		return nil, errors.New("это ссылка vpn://, а нужен файл .conf. В AmneziaVPN выбери «Поделиться» и формат AmneziaWG (или WireGuard) native")
	}
	sections := map[string]map[string]string{"interface": {}, "peer": {}}
	current := ""
	peers := 0
	extraPeers := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if m := sectionRe.FindStringSubmatch(line); m != nil {
			current = strings.ToLower(m[1])
			if current == "peer" {
				peers++
				if peers > 1 {
					current = ""
					extraPeers = true
				}
			}
			continue
		}
		sec, ok := sections[current]
		if !ok {
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 1 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		sec[key] = strings.TrimSpace(line[eq+1:]) // the value may contain "=" itself (base64)
	}
	in, peer := sections["interface"], sections["peer"]
	if len(in) == 0 || len(peer) == 0 {
		return nil, errors.New("в файле нет секций [Interface] и [Peer]. Нужен конфиг WireGuard или AmneziaWG в формате .conf")
	}
	c := &Conf{Numbers: map[string]uint32{}, Headers: map[string]any{}, Packets: map[string]string{}, Guard: map[string]any{}, Keepalive: 25, MTU: 1280}
	if extraPeers {
		c.Warnings = append(c.Warnings, "В конфиге несколько секций [Peer], используется первая.")
	}

	c.PrivateKey = in["privatekey"]
	if c.PrivateKey == "" {
		return nil, errors.New("в [Interface] нет PrivateKey")
	}
	if !keyRe.MatchString(c.PrivateKey) {
		return nil, errors.New("PrivateKey в [Interface] не похож на ключ WireGuard")
	}
	c.PublicKey = peer["publickey"]
	if c.PublicKey == "" {
		return nil, errors.New("в [Peer] нет PublicKey")
	}
	if !keyRe.MatchString(c.PublicKey) {
		return nil, errors.New("PublicKey в [Peer] не похож на ключ WireGuard")
	}
	if psk := peer["presharedkey"]; psk != "" {
		if !keyRe.MatchString(psk) {
			return nil, errors.New("PresharedKey в [Peer] не похож на ключ WireGuard")
		}
		c.PresharedKey = psk
	}

	for _, a := range strings.Split(in["address"], ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if !strings.Contains(a, "/") {
			if strings.Contains(a, ":") {
				a += "/128"
			} else {
				a += "/32"
			}
		}
		if _, _, err := net.ParseCIDR(a); err != nil {
			return nil, fmt.Errorf("Address в [Interface] содержит неверный адрес: %s", a)
		}
		c.Addresses = append(c.Addresses, a)
	}
	if len(c.Addresses) == 0 {
		return nil, errors.New("в [Interface] нет Address")
	}

	ep := peer["endpoint"]
	if ep == "" {
		return nil, errors.New("в [Peer] нет Endpoint (адреса сервера)")
	}
	host, portText, err := net.SplitHostPort(ep)
	if err != nil || host == "" {
		return nil, fmt.Errorf("не удалось разобрать Endpoint: %s", ep)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("неверный порт в Endpoint: %s", ep)
	}
	c.Host, c.Port = host, port

	if v := in["mtu"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 576 || n > 9000 {
			return nil, fmt.Errorf("неверный MTU: %s", v)
		}
		c.MTU = n
	}
	if v := peer["persistentkeepalive"]; v != "" {
		val, on, err := span("PersistentKeepalive", v) // AmneziaWG 3 allows a range here
		if err != nil {
			return nil, fmt.Errorf("неверный PersistentKeepalive: %s", v)
		}
		if on {
			switch x := val.(type) {
			case int:
				c.Keepalive = x
			case string:
				c.KeepaliveSpan = x
			}
		}
	}

	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4"} {
		v := in[k]
		if v == "" {
			continue
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("параметр %s должен быть числом, а в конфиге: %s", strings.ToUpper(k[:1])+k[1:], v)
		}
		c.Numbers[k] = uint32(n)
	}
	for _, k := range []string{"h1", "h2", "h3", "h4"} {
		v := in[k]
		if v == "" {
			continue
		}
		if n, err := strconv.ParseUint(v, 10, 32); err == nil {
			c.Headers[k] = uint32(n)
			continue
		}
		m := rangeRe.FindStringSubmatch(v)
		if m == nil {
			return nil, fmt.Errorf("параметр %s должен быть числом или диапазоном вида 100-200, а в конфиге: %s", strings.ToUpper(k), v)
		}
		a, errA := strconv.ParseUint(m[1], 10, 32)
		b, errB := strconv.ParseUint(m[2], 10, 32)
		if errA != nil || errB != nil || a > b {
			return nil, fmt.Errorf("неверный диапазон в параметре %s: %s", strings.ToUpper(k), v)
		}
		c.Headers[k] = m[1] + "-" + m[2]
	}
	for _, k := range []string{"i1", "i2", "i3", "i4", "i5"} {
		if v := in[k]; v != "" {
			c.Packets[k] = v
		}
	}

	// AmneziaWG 3.x: header protection, extra padding, ranged timings
	if v := in["headerprotectionkey"]; v != "" {
		if !keyRe.MatchString(v) {
			return nil, errors.New("HeaderProtectionKey в [Interface] не похож на ключ: нужна строка, как у остальных ключей")
		}
		// the padding in front of every packet carries a number the header cipher needs
		for _, k := range []string{"s1", "s2", "s3", "s4"} {
			n, set := c.Numbers[k]
			if !set {
				return nil, fmt.Errorf("с HeaderProtectionKey нужны все параметры S1–S4, а %s в конфиге нет", strings.ToUpper(k))
			}
			if n < 12 {
				return nil, fmt.Errorf("с HeaderProtectionKey каждый из параметров S1–S4 должен быть не меньше 12, а в конфиге %s = %d", strings.ToUpper(k), n)
			}
		}
		c.Guard["header_protection_key"] = v
	}
	for _, k := range spanKeys {
		v := in[strings.ToLower(k[0])]
		if v == "" {
			continue
		}
		val, on, err := span(k[0], v)
		if err != nil {
			return nil, err
		}
		if on {
			c.Guard[k[1]] = val
		}
	}
	for _, k := range switchKeys {
		v := in[strings.ToLower(k[0])]
		if v == "" {
			continue
		}
		on, err := onOff(k[0], v)
		if err != nil {
			return nil, err
		}
		if on {
			c.Guard[k[1]] = true
		}
	}

	var unknown []string
	for k := range in {
		if !knownInterface[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		c.Warnings = append(c.Warnings, "Параметры не поддерживаются и пропущены: "+strings.Join(unknown, ", ")+". Если туннель не поднимется, причина может быть в них.")
	}
	return c, nil
}

// Options for the generated sing-box config. The zero value is the usual split:
// everything through the VPN except Russian sites, the home network and the user's own rules.
type Options struct {
	ServerIP  string // resolved address of the endpoint
	DNSDirect string
	DNSVPN    string

	NoSplit      bool   // everything goes through the VPN; only the home network stays direct (also the "locked" state)
	RestDirect   bool   // "everything else" goes direct, only the VPN lists go into the tunnel
	ProbeOnly    bool   // no virtual adapter: programs are not captured, sing-box only keeps trying the server
	DirectSecret string // password of the local SOCKS that always goes direct
}

// TemplateVersion changes whenever the routing part of the generated config changes.
const TemplateVersion = 3

// Build produces the complete sing-box config for the given server address.
func (c *Conf) Build(o Options) ([]byte, error) {
	if net.ParseIP(o.ServerIP) == nil {
		return nil, fmt.Errorf("неверный адрес сервера: %q", o.ServerIP)
	}
	peer := map[string]any{
		"address":                       o.ServerIP,
		"port":                          c.Port,
		"public_key":                    c.PublicKey,
		"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
		"persistent_keepalive_interval": c.Keepalive,
	}
	if c.KeepaliveSpan != "" {
		peer["persistent_keepalive_interval"] = c.KeepaliveSpan
	}
	if c.PresharedKey != "" {
		peer["pre_shared_key"] = c.PresharedKey
	}
	endpoint := map[string]any{
		"type":        "wireguard",
		"tag":         "awg",
		"system":      false,
		"mtu":         c.MTU,
		"address":     c.Addresses,
		"private_key": c.PrivateKey,
		"peers":       []any{peer},
	}
	for k, v := range c.Numbers {
		endpoint[k] = v
	}
	for k, v := range c.Headers {
		endpoint[k] = v
	}
	for k, v := range c.Packets {
		endpoint[k] = v
	}
	for k, v := range c.Guard {
		endpoint[k] = v
	}
	return json.MarshalIndent(template(endpoint, c.HasIPv6(), o), "", "  ")
}

// Rebuild takes a config made by any version or for any mode and returns the same server
// with the routing part for the given options. The server section (keys, addresses,
// AmneziaWG parameters) is kept as is; only the server address is replaced when the options name one.
func Rebuild(old []byte, o Options) ([]byte, error) {
	var cfg struct {
		Endpoints []map[string]any `json:"endpoints"`
	}
	dec := json.NewDecoder(strings.NewReader(string(old)))
	dec.UseNumber() // keep large numbers (magic headers) exactly
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if len(cfg.Endpoints) == 0 || cfg.Endpoints[0]["private_key"] == nil {
		return nil, errors.New("в конфиге нет раздела сервера")
	}
	endpoint := cfg.Endpoints[0]
	endpoint["tag"] = "awg"
	if o.ServerIP != "" {
		// the address the service knows wins over whatever the file holds
		if peers, ok := endpoint["peers"].([]any); ok && len(peers) > 0 {
			if peer, ok := peers[0].(map[string]any); ok {
				peer["address"] = o.ServerIP
			}
		}
	}
	v6 := false
	if list, ok := endpoint["address"].([]any); ok {
		for _, a := range list {
			if s, ok := a.(string); ok && strings.Contains(s, ":") {
				v6 = true
			}
		}
	}
	return json.MarshalIndent(template(endpoint, v6, o), "", "  ")
}

// template is the routing around a server section: where programs, sites and everything else go.
//
//	usual        programs and sites by the lists, Russia direct, the rest into the VPN
//	NoSplit      the home network direct, everything else into the VPN
//	RestDirect   the VPN lists into the tunnel, everything else direct
//	ProbeOnly    nothing is captured: the system sends traffic as if there were no VPN
func template(endpoint map[string]any, hasV6 bool, o Options) map[string]any {
	if o.DNSDirect == "" {
		o.DNSDirect = "77.88.8.8"
	}
	if o.DNSVPN == "" {
		o.DNSVPN = "1.1.1.1"
	}
	strategy := "ipv4_only"
	if hasV6 {
		strategy = "prefer_ipv4"
	}
	ruleSet := func(tag, format, file string) map[string]any {
		return map[string]any{"type": "local", "tag": tag, "format": format, "path": "rules/" + file}
	}
	dnsTo := func(server string, sets ...string) map[string]any {
		return map[string]any{"rule_set": sets, "action": "route", "server": server}
	}
	routeTo := func(outbound string, sets ...string) map[string]any {
		return map[string]any{"rule_set": sets, "action": "route", "outbound": outbound}
	}

	// Local SOCKS used only by the service itself. "probe-in" goes strictly into the tunnel and tells
	// whether the VPN is alive; "direct-in" goes strictly past it and tells the direct address.
	inbounds := []any{}
	if !o.ProbeOnly {
		inbounds = append(inbounds, map[string]any{
			"type":           "tun",
			"tag":            "tun-in",
			"interface_name": "switchyard-tun",
			"address":        []string{TunV4 + "/30", TunV6 + "/126"},
			"auto_route":     true,
			"strict_route":   true,
		})
	}
	inbounds = append(inbounds, map[string]any{"type": "socks", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": ProbePort})
	direct := map[string]any{"type": "socks", "tag": "direct-in", "listen": "127.0.0.1", "listen_port": DirectPort}
	if o.DirectSecret != "" {
		// without the password a program could use this door to walk past the VPN
		direct["users"] = []any{map[string]any{"username": DirectUser, "password": o.DirectSecret}}
	}
	inbounds = append(inbounds, direct)

	// Order matters: the first rule that matches wins. Programs come before sites.
	dnsRules := []any{map[string]any{"inbound": []string{"direct-in"}, "action": "route", "server": "dns-direct"}}
	rules := []any{
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
		map[string]any{"inbound": []string{"probe-in"}, "action": "route", "outbound": "awg"},
		map[string]any{"inbound": []string{"direct-in"}, "action": "route", "outbound": "direct"},
		map[string]any{"ip_is_private": true, "action": "route", "outbound": "direct"},
	}
	final, dnsFinal := "awg", "dns-vpn"
	switch {
	case o.ProbeOnly:
		final = "direct"
	case o.NoSplit:
		// nothing else: the rest falls into the tunnel
	case o.RestDirect:
		dnsRules = append(dnsRules, dnsTo("dns-direct", "direct-apps"), dnsTo("dns-vpn", "vpn-apps"), dnsTo("dns-vpn", "vpn-domains"))
		rules = append(rules, routeTo("direct", "direct-apps"), routeTo("awg", "vpn-apps"), routeTo("awg", "vpn-domains"))
		final, dnsFinal = "direct", "dns-direct"
	default:
		dnsRules = append(dnsRules, dnsTo("dns-direct", "direct-apps"), dnsTo("dns-vpn", "vpn-apps"), dnsTo("dns-vpn", "vpn-domains"),
			dnsTo("dns-direct", "direct-domains", "geosite-ru"))
		rules = append(rules, routeTo("direct", "direct-apps"), routeTo("awg", "vpn-apps"), routeTo("awg", "vpn-domains"),
			routeTo("direct", "direct-domains", "geosite-ru"), routeTo("direct", "geoip-ru"))
	}

	return map[string]any{
		"log": map[string]any{"level": "warn", "output": "box.log", "timestamp": true},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"type": "udp", "tag": "dns-vpn", "server": o.DNSVPN, "detour": "awg"},
				map[string]any{"type": "udp", "tag": "dns-direct", "server": o.DNSDirect},
			},
			"rules":    dnsRules,
			"final":    dnsFinal,
			"strategy": strategy,
		},
		"endpoints": []any{endpoint},
		"inbounds":  inbounds,
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"rules": rules,
			"rule_set": []any{
				ruleSet("direct-apps", "source", "direct-apps.json"),
				ruleSet("vpn-apps", "source", "vpn-apps.json"),
				ruleSet("direct-domains", "source", "direct-domains.json"),
				ruleSet("vpn-domains", "source", "vpn-domains.json"),
				ruleSet("geosite-ru", "binary", "geosite-ru.srs"),
				ruleSet("geoip-ru", "binary", "geoip-ru.srs"),
			},
			// In the usual mode anything not matched above goes into the VPN and there is no "direct"
			// fallback: this is the kill switch at the routing level.
			"final":                   final,
			"auto_detect_interface":   true,
			"find_process":            true,
			"default_domain_resolver": "dns-direct",
		},
	}
}
