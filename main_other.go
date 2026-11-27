//go:build !windows

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"switchyard/internal/core"
	"switchyard/internal/fakeplat"
	"switchyard/internal/ui"
)

// On other systems the program only runs as a development server over an imitation of Windows.
// It is used to check the interface in a browser.
func run(args []string) int {
	fs := flag.NewFlagSet("dev", flag.ExitOnError)
	data := fs.String("data", "", "data folder")
	install := fs.String("install", ".", "install folder (with rules/*.srs)")
	box := fs.String("box", "", "real sing-box binary for config checks")
	_ = fs.Parse(args)
	if *data == "" {
		fmt.Fprintln(os.Stderr, "usage: switchyard -data DIR [-install DIR] [-box PATH]")
		return 2
	}
	w := fakeplat.NewWorld(*install)
	w.BoxPath = *box
	// the imitation looks at the server the running config points at (a staged outage changes it)
	w.ServerIP = func() string {
		var cfg struct {
			Endpoints []struct {
				Peers []struct{ Address string }
			}
		}
		raw, _ := os.ReadFile(filepath.Join(*data, "config.json"))
		if json.Unmarshal(raw, &cfg) != nil || len(cfg.Endpoints) == 0 || len(cfg.Endpoints[0].Peers) == 0 {
			return ""
		}
		return cfg.Endpoints[0].Peers[0].Address
	}
	timing := core.DefaultTiming()
	timing.Tick = 2 * time.Second
	timing.ConnectPoll = 700 * time.Millisecond
	timing.ConnectWait = 6 * time.Second
	timing.CheckPause = 300 * time.Millisecond
	timing.BootGrace = 6 * time.Second
	ctl := core.NewController(fakeplat.Platform{W: w}, fakeplat.Net{W: w}, *data, version+"-dev", timing)
	if err := ctl.Startup(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	srv, err := core.NewServer(ctl, ui.FS())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// scenario switches for the imitation
	go http.ListenAndServe("127.0.0.1:17999", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			// what the imitation of Windows looks like right now
			w.Do(func(w *fakeplat.World) {
				json.NewEncoder(rw).Encode(map[string]any{
					"running": w.Running, "tun": w.BoxTun, "final": w.BoxFinal,
					"active": w.Active, "blocked": w.Blocked, "lock": w.Lock,
				})
			})
			return
		}
		var in map[string]any
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(rw, "bad json", 400)
			return
		}
		w.Do(func(w *fakeplat.World) {
			for k, v := range in {
				b, _ := v.(bool)
				switch k {
				case "tunnelUp":
					w.TunnelUp = b
				case "breakWhenBlocked":
					w.BreakWhenBlocked = b
				case "running":
					w.Running = b
				case "fwDelayMs":
					f, _ := v.(float64)
					w.FwDelay = time.Duration(f) * time.Millisecond
				case "openRules":
					w.OpenRules = nil
					if list, ok := v.([]any); ok {
						for _, x := range list {
							w.OpenRules = append(w.OpenRules, fmt.Sprint(x))
						}
					}
				}
			}
		})
		fmt.Fprintln(rw, "ok")
	}))
	fmt.Println(srv.URL())
	if err := srv.Serve(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
