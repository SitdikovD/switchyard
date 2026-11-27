// Command gen writes the sing-box config that Switchyard itself builds for a .conf file.
// The tunnel test uses it so that the client side of the test is the real generator, not a hand-written config.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"switchyard/internal/awg"
)

func main() {
	conf := flag.String("conf", "", "client .conf")
	out := flag.String("out", "", "where to write the sing-box config")
	server := flag.String("server", "127.0.0.1", "address of the server")
	flag.Parse()
	text, err := os.ReadFile(*conf)
	if err != nil {
		fail(err)
	}
	c, err := awg.Parse(string(text))
	if err != nil {
		fail(err)
	}
	// the mode without a virtual adapter: a local SOCKS port that always goes into the tunnel
	data, err := c.Build(awg.Options{ServerIP: *server, ProbeOnly: true, DirectSecret: "test"})
	if err != nil {
		fail(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		fail(err)
	}
	// test only: the server sits on the loopback, so the engine must not tie its socket to the outside adapter
	doc["route"].(map[string]any)["auto_detect_interface"] = false
	doc["log"] = map[string]any{"level": "debug", "timestamp": true}
	data, _ = json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(*out, data, 0o600); err != nil {
		fail(err)
	}
	fmt.Printf("generation %d, warnings %d\n", c.Generation(), len(c.Warnings))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
