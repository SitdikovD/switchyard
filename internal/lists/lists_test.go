package lists

import (
	"encoding/json"
	"regexp"
	"testing"
)

func TestNormalizeApp(t *testing.T) {
	ok := map[string]string{
		"cs2":                            "cs2.exe",
		" Discord.exe ":                  "Discord.exe",
		`D:\My Games`:                    `D:\My Games\`,
		`"C:/Program Files/Epic Games/"`: `C:\Program Files\Epic Games\`,
		`C:\Игры\World of Tanks\wot.EXE`: `C:\Игры\World of Tanks\wot.EXE`,
		`E:\SteamLibrary\`:               `E:\SteamLibrary\`,
	}
	for in, want := range ok {
		got, err := NormalizeApp(in)
		if err != nil || got != want {
			t.Errorf("NormalizeApp(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "   ", `\\server\share\x.exe`, "a|b.exe", "what?.exe", `Games\x.exe`, "c:foo", "x\ny.exe"} {
		if got, err := NormalizeApp(bad); err == nil {
			t.Errorf("NormalizeApp(%q) = %q, want error", bad, got)
		}
	}
}

func TestAppPatternMatching(t *testing.T) {
	entries := []string{"steam.exe", `D:\My Games (x86)`, `C:\Игры\World of Tanks\WorldOfTanks.exe`, "cs2"}
	cases := map[string]bool{
		`C:\Program Files (x86)\Steam\Steam.exe`:                     true,
		`C:\Program Files (x86)\Steam\notsteam.exe`:                  false,
		`C:\Program Files (x86)\Steam\steam.exe.bak`:                 false,
		`d:\my games (x86)\Game\bin\game.exe`:                        true,
		`D:\My Games (x86)2\x.exe`:                                   false,
		`c:\игры\world of tanks\worldoftanks.exe`:                    true,
		`E:\SteamLibrary\steamapps\common\cs\game\bin\win64\CS2.exe`: true,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`:      false,
	}
	for path, want := range cases {
		if got := MatchApp(entries, path); got != want {
			t.Errorf("MatchApp(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	ok := map[string]string{
		"YouTube.com":                "youtube.com",
		"*.Example.RU":               "example.ru",
		"https://Пример.рф/path?x=1": "xn--e1afmkfd.xn--p1ai",
		".ru":                        "ru",
		"http://user@host.org:8080/": "host.org",
		"рф":                         "xn--p1ai",
		"москва.рф":                  "xn--80adxhks.xn--p1ai",
		"bücher.de":                  "xn--bcher-kva.de",
	}
	for in, want := range ok {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "not a domain!", "a..b", "-x.com", "exa_mple.com", "***"} {
		if got, err := NormalizeDomain(bad); err == nil {
			t.Errorf("NormalizeDomain(%q) = %q, want error", bad, got)
		}
	}
}

func TestNormalizeListAndRuleSet(t *testing.T) {
	n, err := Normalize(Apps, []string{"cs2", "CS2.EXE", "", `D:\Games`})
	if err != nil || len(n) != 2 {
		t.Fatalf("Normalize = %v, %v", n, err)
	}
	data, err := RuleSet(Apps, n)
	if err != nil {
		t.Fatal(err)
	}
	var rs struct {
		Version int
		Rules   []map[string][]string
	}
	if err := json.Unmarshal(data, &rs); err != nil {
		t.Fatal(err)
	}
	if rs.Version != 3 || len(rs.Rules) != 1 || len(rs.Rules[0]["process_path_regex"]) != 2 {
		t.Fatalf("unexpected rule-set: %s", data)
	}
	for _, p := range rs.Rules[0]["process_path_regex"] {
		if _, err := regexp.Compile(p); err != nil {
			t.Errorf("pattern %q does not compile: %v", p, err)
		}
	}
	empty, _ := RuleSet(Direct, nil)
	if string(empty) != "{\n  \"rules\": [],\n  \"version\": 3\n}" {
		t.Errorf("empty rule-set = %s", empty)
	}
	if _, err := Normalize(VPN, []string{"ok.com", "bad domain"}); err == nil {
		t.Error("bad domain accepted")
	}
}
