package core_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"switchyard/internal/core"
)

func TestParseFwOutput(t *testing.T) {
	out := "WARNING: something\r\nKSRESULT {\"ok\":true,\"narrowed\":312,\"open\":[\"\\u041f\\u0440\\u0430\\u0432\\u0438\\u043b\\u043e\"],\"active\":true,\"blocked\":true,\"intact\":true,\"lock\":\"open\"}\r\n"
	r, ok := core.ParseFwOutput(out)
	if !ok || !r.OK || r.Narrowed != 312 || len(r.Open) != 1 || r.Open[0] != "Правило" || !r.Intact || r.Lock != "open" {
		t.Fatalf("parsed %+v %v", r, ok)
	}
	r, ok = core.ParseFwOutput("KSRESULT {\"ok\":false,\"error\":\"\\u0421\\u043b\\u0443\\u0436\\u0431\\u0430\"}")
	if !ok || r.OK || r.Error != "Служба" {
		t.Fatalf("parsed %+v %v", r, ok)
	}
	if _, ok := core.ParseFwOutput("powershell: file not found"); ok {
		t.Error("garbage accepted")
	}
}

// The real bridge script, run by PowerShell over the firewall imitation, must produce answers the service understands.
func TestBridgeOutputIsUnderstood(t *testing.T) {
	driver := os.Getenv("FW_BRIDGE_DRIVER") // a pwsh script that prints the raw output of fw.ps1 for the action given
	pwsh := os.Getenv("PWSH")
	if driver == "" || pwsh == "" {
		t.Skip("FW_BRIDGE_DRIVER / PWSH not set")
	}
	run := func(action string) core.FwResult {
		out, err := exec.Command(pwsh, "-NoProfile", "-File", driver, action).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", action, err, out)
		}
		r, ok := core.ParseFwOutput(string(out))
		if !ok {
			t.Fatalf("%s: no answer in output:\n%s", action, out)
		}
		return r
	}
	if out, err := exec.Command(pwsh, "-NoProfile", "-File", driver, "reset").CombinedOutput(); err != nil {
		t.Fatalf("reset: %v\n%s", err, out)
	}
	if r := run("status"); !r.OK || r.Active || r.Lock != "missing" {
		t.Errorf("status before: %+v", r)
	}
	if r := run("enable"); !r.OK || r.Narrowed != 8 || strings.Join(r.Open, ",") != "Locked-Rule" {
		t.Errorf("enable: %+v", r)
	}
	if r := run("status"); !r.Active || !r.Blocked || !r.Intact || r.Lock != "open" {
		t.Errorf("status after enable: %+v", r)
	}
	if r := run("lock-noip"); r.OK || r.Error == "" {
		t.Errorf("lock without address: %+v", r)
	}
}
