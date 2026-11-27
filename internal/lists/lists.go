// Package lists turns the user's lists of programs and domains into sing-box rule-set files.
package lists

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Kinds of lists. A rule is "what goes where": a program or a site, through the VPN or directly.
const (
	Apps    = "apps"    // programs that go directly, past the VPN
	VPNApps = "vpnapps" // programs that always go through the VPN
	Direct  = "direct"  // sites that go directly
	VPN     = "vpn"     // sites that always go through the VPN
)

// Kinds lists every kind in a fixed order.
var Kinds = []string{Apps, VPNApps, Direct, VPN}

// IsApps reports whether a kind holds programs (as opposed to sites).
func IsApps(kind string) bool { return kind == Apps || kind == VPNApps }

// FileName is the rule-set file for a list kind (inside the rules folder).
func FileName(kind string) string {
	switch kind {
	case Apps:
		return "direct-apps.json"
	case VPNApps:
		return "vpn-apps.json"
	case Direct:
		return "direct-domains.json"
	case VPN:
		return "vpn-domains.json"
	}
	return ""
}

// KindFor returns the list for a rule: what is "app" or "site", track is "vpn" or "direct".
func KindFor(what, track string) string {
	switch {
	case what == "app" && track == "direct":
		return Apps
	case what == "app" && track == "vpn":
		return VPNApps
	case what == "site" && track == "direct":
		return Direct
	case what == "site" && track == "vpn":
		return VPN
	}
	return ""
}

// Classify guesses whether the text names a program or a site.
// A program: ends with .exe, is a path, or has no dot at all ("cs2"). Everything else is a site.
func Classify(text string) string {
	t := strings.ToLower(strings.Trim(strings.TrimSpace(text), `"`))
	if strings.Contains(t, "://") {
		return "site"
	}
	if strings.HasSuffix(t, ".exe") || strings.Contains(t, `\`) || (len(t) > 1 && t[1] == ':') {
		return "app"
	}
	if strings.Contains(t, "/") {
		return "site"
	}
	if !strings.Contains(t, ".") {
		return "app"
	}
	return "site"
}

// Defaults used on first start.
func Defaults() map[string][]string {
	return map[string][]string{
		Apps:    {},
		VPNApps: {},
		Direct:  {"yandex.net", "yandex.com", "yastatic.net", "vk.com", "userapi.com", "mycdn.me"},
		VPN: {
			"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "youtube-nocookie.com",
			"discord.com", "discord.gg", "discord.media", "discordapp.com", "discordapp.net",
			"instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net",
			"x.com", "twitter.com", "twimg.com",
			"chatgpt.com", "openai.com", "claude.ai", "anthropic.com",
			"linkedin.com", "telegram.org", "t.me",
		},
	}
}

// NormalizeApp cleans one entry of the programs list:
//
//	cs2            -> cs2.exe            any program with this file name
//	D:\Games       -> D:\Games\          everything started from the folder and its subfolders
//	C:\X\app.exe   -> C:\X\app.exe       one particular file
func NormalizeApp(entry string) (string, error) {
	e := strings.TrimSpace(entry)
	e = strings.Trim(e, `"`)
	e = strings.ReplaceAll(e, "/", `\`)
	if e == "" {
		return "", fmt.Errorf("пустая строка")
	}
	if len(e) > 400 {
		return "", fmt.Errorf("слишком длинная запись")
	}
	for _, r := range e {
		if r < 32 || strings.ContainsRune(`<>|*?"`, r) {
			return "", fmt.Errorf("недопустимый символ в записи: %s", entry)
		}
	}
	lower := strings.ToLower(e)
	if strings.Contains(e, `\`) {
		if len(e) < 3 || e[1] != ':' || e[2] != '\\' || !unicode.IsLetter(rune(e[0])) {
			return "", fmt.Errorf("путь должен начинаться с буквы диска, например D:\\Games: %s", entry)
		}
		if !strings.HasSuffix(lower, ".exe") && !strings.HasSuffix(e, `\`) {
			e += `\`
		}
		return e, nil
	}
	if strings.Contains(e, ":") {
		return "", fmt.Errorf("недопустимый символ в имени программы: %s", entry)
	}
	if !strings.HasSuffix(lower, ".exe") {
		e += ".exe"
	}
	return e, nil
}

// regexLiteral escapes text for Go (RE2) regular expressions: everything except letters and digits gets a backslash.
func regexLiteral(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r > 127 || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		} else {
			b.WriteByte('\\')
			b.WriteRune(r)
		}
	}
	return b.String()
}

// AppPattern turns a normalized programs-list entry into a case-insensitive regular expression over the full process path.
func AppPattern(normalized string) string {
	lower := strings.ToLower(normalized)
	if strings.Contains(normalized, `\`) {
		if strings.HasSuffix(lower, ".exe") {
			return "(?i)^" + regexLiteral(normalized) + "$"
		}
		return "(?i)^" + regexLiteral(strings.TrimRight(normalized, `\`)) + `\\`
	}
	return `(?i)\\` + regexLiteral(normalized) + "$"
}

// MatchApp reports whether a process path matches any entry of the programs list.
func MatchApp(entries []string, path string) bool {
	for _, e := range entries {
		n, err := NormalizeApp(e)
		if err != nil {
			continue
		}
		if re, err := regexp.Compile(AppPattern(n)); err == nil && re.MatchString(path) {
			return true
		}
	}
	return false
}

var (
	schemeRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)
	domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
)

// NormalizeDomain cleans one entry of a domain list: lower case, no scheme, path, port or wildcard; Cyrillic becomes punycode.
// The result matches the domain itself and all of its subdomains.
func NormalizeDomain(entry string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(entry))
	d = schemeRe.ReplaceAllString(d, "")
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if i := strings.LastIndex(d, "@"); i >= 0 {
		d = d[i+1:]
	}
	if i := strings.Index(d, ":"); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimLeft(d, "*")
	d = strings.Trim(d, ".")
	if d == "" {
		return "", fmt.Errorf("запись не похожа на домен: %s", entry)
	}
	labels := strings.Split(d, ".")
	for i, l := range labels {
		if l == "" {
			return "", fmt.Errorf("запись не похожа на домен: %s", entry)
		}
		ascii := true
		for _, r := range l {
			if r > 127 {
				ascii = false
				break
			}
		}
		if !ascii {
			p, err := punycode(l)
			if err != nil {
				return "", fmt.Errorf("запись не похожа на домен: %s", entry)
			}
			labels[i] = "xn--" + p
		}
	}
	d = strings.Join(labels, ".")
	if len(d) > 253 || !domainRe.MatchString(d) {
		return "", fmt.Errorf("запись не похожа на домен: %s", entry)
	}
	return d, nil
}

// Normalize cleans a whole list, drops duplicates and keeps the order. The first bad entry is an error.
func Normalize(kind string, entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for _, e := range entries {
		if strings.TrimSpace(e) == "" {
			continue
		}
		var n string
		var err error
		if IsApps(kind) {
			n, err = NormalizeApp(e)
		} else {
			n, err = NormalizeDomain(e)
		}
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(n)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, n)
	}
	if len(out) > 5000 {
		return nil, fmt.Errorf("слишком длинный список: %d записей", len(out))
	}
	return out, nil
}

// RuleSet builds the sing-box rule-set source file for a normalized list.
func RuleSet(kind string, normalized []string) ([]byte, error) {
	rules := []any{}
	if len(normalized) > 0 {
		if IsApps(kind) {
			patterns := make([]string, 0, len(normalized))
			for _, e := range normalized {
				p := AppPattern(e)
				if _, err := regexp.Compile(p); err != nil {
					return nil, fmt.Errorf("запись %q не превращается в правило: %v", e, err)
				}
				patterns = append(patterns, p)
			}
			rules = append(rules, map[string]any{"process_path_regex": patterns})
		} else {
			rules = append(rules, map[string]any{"domain_suffix": normalized})
		}
	}
	return json.MarshalIndent(map[string]any{"version": 3, "rules": rules}, "", "  ")
}

// punycode encodes one label (RFC 3492) without the "xn--" prefix.
func punycode(label string) (string, error) {
	const (
		base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
		initialBias, initialN        = 72, 128
	)
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > ((base-tmin)*tmax)/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	runes := []rune(label)
	var out []byte
	for _, r := range runes {
		if r < 128 {
			out = append(out, byte(r))
		}
	}
	basic := len(out)
	handled := basic
	if basic > 0 {
		out = append(out, '-')
	}
	n, delta, bias := initialN, 0, initialBias
	for handled < len(runes) {
		m := rune(0x10FFFF + 1)
		for _, r := range runes {
			if int(r) >= n && r < m {
				m = r
			}
		}
		if int(m)-n > (1<<31-1-delta)/(handled+1) {
			return "", fmt.Errorf("punycode overflow")
		}
		delta += (int(m) - n) * (handled + 1)
		n = int(m)
		for _, r := range runes {
			if int(r) < n {
				delta++
			}
			if int(r) == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tmin {
						t = tmin
					} else if t > tmax {
						t = tmax
					}
					if q < t {
						break
					}
					out = append(out, digit(t+(q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out = append(out, digit(q))
				bias = adapt(delta, handled+1, handled == basic)
				delta = 0
				handled++
			}
		}
		delta++
		n++
	}
	return string(out), nil
}
