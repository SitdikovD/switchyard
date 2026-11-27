package core_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"switchyard/internal/core"
)

func sp(v ...any) string { return strings.TrimSpace(fmt.Sprintln(v...)) }

type client struct {
	t     *testing.T
	base  string
	token string
}

func (c client) do(method, path string, body any, mod func(r *http.Request)) (int, map[string]any, string) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("X-Switchyard-Token", c.token)
	}
	if mod != nil {
		mod(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, string(raw)
}

func TestAPI(t *testing.T) {
	e := newEnv(t, nil)
	ui := fstest.MapFS{"index.html": {Data: []byte("<html>Switchyard</html>")}, "app.js": {Data: []byte("// js")}}
	srv, err := core.NewServer(e.c, ui)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	defer srv.Close()
	base := fmt.Sprintf("http://127.0.0.1:%d", srv.Port())
	c := client{t: t, base: base, token: srv.Token()}
	anon := client{t: t, base: base}

	// the interface itself is public, the API is not
	code, _, raw := anon.do("GET", "/", nil, nil)
	e.want("index served", sp(code, strings.Contains(raw, "Switchyard")), "200 true")
	code, _, _ = anon.do("GET", "/api/state", nil, nil)
	e.want("no token", code, 401)
	code, _, _ = client{t: t, base: base, token: strings.Repeat("0", 64)}.do("GET", "/api/state", nil, nil)
	e.want("wrong token", code, 401)
	code, _, _ = c.do("GET", "/api/state", nil, func(r *http.Request) { r.Host = "evil.example:80" })
	e.want("foreign host name (DNS rebinding)", code, 403)
	code, _, _ = c.do("POST", "/api/connect", nil, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") })
	e.want("foreign origin", code, 401)
	code, _, _ = c.do("POST", "/", nil, nil)
	e.want("POST to a page", code, 405)
	code, _, _ = c.do("GET", "/api/nope", nil, nil)
	e.want("unknown api path", code, 404)
	code, _, _ = c.do("GET", "/api/connect", nil, nil)
	if code == 200 {
		t.Error("connect must not work with GET")
	}

	code, st, _ := c.do("GET", "/api/state", nil, nil)
	e.want("state", sp(code, st["phase"], st["hasConfig"]), "200 off false")

	code, out, _ := c.do("POST", "/api/connect", nil, nil)
	e.want("connect without config is a user error", code, 400)
	if !strings.Contains(sp(out["error"]), "загрузи конфиг") {
		t.Errorf("error text: %v", out)
	}

	code, out, _ = c.do("POST", "/api/config", map[string]string{"name": "s.conf", "text": "vpn://x"}, nil)
	e.want("bad config", code, 400)
	code, out, raw = c.do("POST", "/api/config", map[string]string{"name": "s.conf", "text": sampleConf(t)}, nil)
	e.want("good config", sp(code, out["server"], out["awg"]), "200 203.0.113.10:51820 true")
	if strings.Contains(raw, "AAAAAAAA") {
		t.Error("the answer leaks a key")
	}
	code, _, _ = c.do("POST", "/api/config", nil, func(r *http.Request) {
		r.Body = io.NopCloser(strings.NewReader("name=x"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})
	e.want("form posts are refused (cross-site forms cannot send JSON)", code, 400)
	big := strings.Repeat("x", 2<<20)
	code, _, _ = c.do("POST", "/api/config", map[string]string{"name": "big", "text": big}, nil)
	e.want("oversized body", code, 400)

	code, _, _ = c.do("POST", "/api/connect", nil, func(r *http.Request) { r.Header.Set("Origin", base) })
	e.want("connect from our own page", code, 200)
	_, st, raw = c.do("GET", "/api/state", nil, nil)
	e.want("connected", sp(st["phase"], st["vpnIp"]), "on 198.51.100.7")
	if strings.Contains(raw, "AAAAAAAA") || strings.Contains(raw, srv.Token()) {
		t.Error("state leaks a secret")
	}

	code, out, _ = c.do("PUT", "/api/lists/apps", map[string]any{"entries": []string{"cs2", "bad|x"}}, nil)
	e.want("bad list entry", code, 400)
	code, out, _ = c.do("PUT", "/api/lists/apps", map[string]any{"entries": []string{"cs2"}}, nil)
	e.want("list saved", sp(code, out["entries"]), "200 [cs2.exe]")
	code, out, _ = c.do("GET", "/api/lists", nil, nil)
	e.want("lists", sp(code, out["apps"]), "200 [cs2.exe]")
	code, _, raw = c.do("GET", "/api/processes", nil, nil)
	e.want("processes", sp(code, strings.Contains(raw, `"name":"cs2.exe"`), strings.Contains(raw, `"track":"direct"`)), "200 true true")
	code, out, _ = c.do("POST", "/api/route", map[string]string{"what": "auto", "value": "youtube.com", "track": "direct"}, nil)
	e.want("route api moves a site", sp(code, strings.Contains(sp(out["direct"]), "youtube.com"), strings.Contains(sp(out["vpn"]), "youtube.com")), "200 true false")
	code, _, _ = c.do("POST", "/api/route", map[string]string{"what": "auto", "value": "a|b", "track": "vpn"}, nil)
	e.want("route api rejects a bad rule", code, 400)
	code, _, _ = c.do("PUT", "/api/settings", map[string]string{"mode": "soft"}, nil)
	e.want("mode", sp(code, e.c.State().Mode), "200 soft")
	code, out, _ = c.do("PUT", "/api/settings", map[string]any{"killSwitch": false, "split": true, "rest": "direct"}, nil)
	e.want("several switches in one request, the answer is the new state", sp(code, out["killSwitch"], out["split"], out["rest"], out["mode"]), "200 false true direct soft")
	code, _, _ = c.do("PUT", "/api/settings", map[string]any{"rest": "sideways"}, nil)
	e.want("unknown direction", code, 400)
	code, out, _ = c.do("PUT", "/api/settings", map[string]any{"killSwitch": true, "rest": "vpn"}, nil)
	e.want("switches back", sp(code, out["killSwitch"], out["rest"], out["phase"]), "200 true vpn on")
	code, out, _ = c.do("PUT", "/api/config/name", map[string]string{"name": "  Амстердам / AWG  "}, nil)
	e.want("config renamed", sp(code, out["name"], e.c.State().ConfName), "200 Амстердам / AWG Амстердам / AWG")
	code, _, _ = c.do("PUT", "/api/config/name", map[string]string{"name": "  "}, nil)
	e.want("empty name refused", code, 400)
	code, out, raw = c.do("GET", "/api/routes/export", nil, nil)
	e.want("export", sp(code, out["app"], out["kind"], out["rest"], strings.Contains(raw, "cs2.exe")), "200 Switchyard routes vpn true")
	code, out, _ = c.do("POST", "/api/routes/import", map[string]string{"text": strings.Replace(raw, "cs2.exe", "dota2.exe", 1)}, nil)
	e.want("import answers with the lists", sp(code, out["apps"]), "200 [dota2.exe]")
	code, _, _ = c.do("POST", "/api/routes/import", map[string]string{"text": "[Interface]"}, nil)
	e.want("import of something else", code, 400)
	code, out, _ = c.do("GET", "/api/logs?name=service", nil, nil)
	e.want("log", sp(code, strings.Contains(sp(out["text"]), "подключено к 203.0.113.10")), "200 true")
	code, _, _ = c.do("GET", "/api/logs?name=../../secret", nil, nil)
	e.want("log name is a fixed set", code, 400)
	code, _, _ = c.do("DELETE", "/api/config", nil, nil)
	e.want("config cannot be removed while connected", code, 400)
	code, _, _ = c.do("POST", "/api/disconnect", nil, nil)
	e.want("disconnect", sp(code, e.c.State().Phase), "200 off")

	// the token survives a service restart, and the file for the tray is valid
	info, err := core.ReadUIInfo(e.c.Store().UIInfo())
	if err != nil || info.Token != srv.Token() || info.Port != srv.Port() {
		t.Fatalf("ui.json: %+v %v", info, err)
	}
	srv.Close()
	srv2, err := core.NewServer(e.c, ui)
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	e.want("token kept", srv2.Token(), srv.Token())
	os.WriteFile(e.c.Store().UIInfo(), []byte(`{"port":1,"token":"short"}`), 0o644)
	if _, err := core.ReadUIInfo(e.c.Store().UIInfo()); err == nil {
		t.Error("broken ui.json accepted")
	}
}
