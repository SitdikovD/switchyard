module switchyard

go 1.24.0

toolchain go1.24.7

require (
	fyne.io/systray v1.12.2
	github.com/jchv/go-webview2 v0.0.0-20260205173254-56598839c808
	golang.org/x/sys v0.38.0
)

require (
	github.com/godbus/dbus/v5 v5.1.0 // indirect
	github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect
)

// the same modules from their homes on GitHub
replace (
	fyne.io/systray => github.com/fyne-io/systray v1.12.2
	golang.org/x/sys => github.com/golang/sys v0.38.0
)
