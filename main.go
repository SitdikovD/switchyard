// Switchyard: AmneziaWG through sing-box with split tunnelling and a kill switch.
// One program in several roles: the Windows service, the tray icon, the panel window, and install helpers.
package main

import "os"

// version is set at build time.
var version = "1.2.4"

func main() {
	os.Exit(run(os.Args[1:]))
}
