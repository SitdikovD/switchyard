//go:build windows

package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2/pkg/edge"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

// The panel is an ordinary Windows window with the system WebView2 inside. It runs as its own
// unelevated process ("switchyard.exe window"), so the icon near the clock never waits for it.
//
// The width is fixed, the height can be dragged: the routes and the log get more room.

const (
	panelClass = "SwitchyardPanel"
	panelTitle = "Switchyard"

	// client area in CSS pixels
	panelW    = 400
	panelH    = 680
	panelMinH = 520
	panelMaxH = 1040

	// WS_OVERLAPPEDWINDOW without the maximize box
	panelStyle = 0x00CE0000

	// the window could not be shown: the caller opens the browser instead
	exitNoWebView = 3
)

const (
	wmDestroy       = 0x0002
	wmMove          = 0x0003
	wmSize          = 0x0005
	wmActivate      = 0x0006
	wmClose         = 0x0010
	wmGetMinMaxInfo = 0x0024
	wmNcHitTest     = 0x0084
	wmMoving        = 0x0216
	wmDpiChanged    = 0x02E0

	htLeft, htRight, htTop, htTopLeft, htTopRight   = 10, 11, 12, 13, 14
	htBottom, htBottomLeft, htBottomRight, htBorder = 15, 16, 17, 18

	swShow, swRestore = 5, 9

	swpNoSize, swpNoMove, swpNoZOrder, swpNoActivate, swpFrameChanged = 0x0001, 0x0002, 0x0004, 0x0010, 0x0020
)

var (
	user32 = windows.NewLazySystemDLL("user32.dll")
	gdi32  = windows.NewLazySystemDLL("gdi32.dll")
	dwmapi = windows.NewLazySystemDLL("dwmapi.dll")
	shcore = windows.NewLazySystemDLL("shcore.dll")

	pRegisterClassExW         = user32.NewProc("RegisterClassExW")
	pCreateWindowExW          = user32.NewProc("CreateWindowExW")
	pDefWindowProcW           = user32.NewProc("DefWindowProcW")
	pDestroyWindow            = user32.NewProc("DestroyWindow")
	pPostQuitMessage          = user32.NewProc("PostQuitMessage")
	pPostMessageW             = user32.NewProc("PostMessageW")
	pGetMessageW              = user32.NewProc("GetMessageW")
	pTranslateMessage         = user32.NewProc("TranslateMessage")
	pDispatchMessageW         = user32.NewProc("DispatchMessageW")
	pShowWindow               = user32.NewProc("ShowWindow")
	pUpdateWindow             = user32.NewProc("UpdateWindow")
	pSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	pFindWindowW              = user32.NewProc("FindWindowW")
	pIsIconic                 = user32.NewProc("IsIconic")
	pSetWindowPos             = user32.NewProc("SetWindowPos")
	pLoadImageW               = user32.NewProc("LoadImageW")
	pLoadCursorW              = user32.NewProc("LoadCursorW")
	pGetSystemMetrics         = user32.NewProc("GetSystemMetrics")
	pGetCursorPos             = user32.NewProc("GetCursorPos")
	pMonitorFromPoint         = user32.NewProc("MonitorFromPoint")
	pGetMonitorInfoW          = user32.NewProc("GetMonitorInfoW")
	pGetDpiForWindow          = user32.NewProc("GetDpiForWindow")
	pGetDpiForSystem          = user32.NewProc("GetDpiForSystem")
	pAdjustWindowRectEx       = user32.NewProc("AdjustWindowRectEx")
	pAdjustWindowRectExForDpi = user32.NewProc("AdjustWindowRectExForDpi")
	pGetDpiForMonitor         = shcore.NewProc("GetDpiForMonitor")
	pCreateSolidBrush         = gdi32.NewProc("CreateSolidBrush")
	pDwmSetWindowAttribute    = dwmapi.NewProc("DwmSetWindowAttribute")
)

type winPoint struct{ X, Y int32 }

type winRect struct{ Left, Top, Right, Bottom int32 }

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
	Private uint32
}

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type minMaxInfo struct {
	Reserved     winPoint
	MaxSize      winPoint
	MaxPosition  winPoint
	MinTrackSize winPoint
	MaxTrackSize winPoint
}

type monitorInfo struct {
	Size    uint32
	Monitor winRect
	Work    winRect
	Flags   uint32
}

// the one window of this process; the window procedure is a plain function and reads it from here
var panel struct {
	view   *edge.Chromium
	dpi    int32
	closed bool
}

// outerSize is the size of the whole window for a client area given in CSS pixels at this DPI.
func outerSize(cssW, cssH, dpi int32) (int32, int32) {
	r := winRect{Right: cssW * dpi / 96, Bottom: cssH * dpi / 96}
	if pAdjustWindowRectExForDpi.Find() == nil {
		pAdjustWindowRectExForDpi.Call(uintptr(unsafe.Pointer(&r)), panelStyle, 0, 0, uintptr(dpi))
	} else {
		pAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&r)), panelStyle, 0, 0)
	}
	return r.Right - r.Left, r.Bottom - r.Top
}

// placement puts the panel into the bottom right corner of the screen the mouse is on:
// next to the icon it is usually opened from.
func placement() (x, y, w, h, dpi int32) {
	dpi = 96
	if pGetDpiForSystem.Find() == nil {
		if d, _, _ := pGetDpiForSystem.Call(); d != 0 {
			dpi = int32(d)
		}
	}
	x, y = math.MinInt32, math.MinInt32 // CW_USEDEFAULT: let Windows choose
	var pt winPoint
	mi := monitorInfo{}
	mi.Size = uint32(unsafe.Sizeof(mi))
	known := false
	if r, _, _ := pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt))); r != 0 {
		// a POINT is passed by value: both halves in one register
		mon, _, _ := pMonitorFromPoint.Call(uintptr(uint32(pt.X))|uintptr(uint32(pt.Y))<<32, 2)
		if mon != 0 {
			if pGetDpiForMonitor.Find() == nil {
				var dx, dy uint32
				hr, _, _ := pGetDpiForMonitor.Call(mon, 0, uintptr(unsafe.Pointer(&dx)), uintptr(unsafe.Pointer(&dy)))
				if hr == 0 && dx != 0 {
					dpi = int32(dx)
				}
			}
			if r, _, _ := pGetMonitorInfoW.Call(mon, uintptr(unsafe.Pointer(&mi))); r != 0 {
				known = true
			}
		}
	}
	w, h = outerSize(panelW, panelH, dpi)
	if known {
		gap := 8 * dpi / 96
		room := mi.Work.Bottom - mi.Work.Top - 2*gap
		if h > room {
			_, lowest := outerSize(panelW, panelMinH, dpi)
			h = max(room, lowest)
		}
		x = max(mi.Work.Right-w-gap, mi.Work.Left)
		y = max(mi.Work.Bottom-h-gap, mi.Work.Top)
	}
	return x, y, w, h, dpi
}

// darkFrame paints the title bar in the colour of the panel, so the window reads as one piece.
// Older Windows versions ignore what they do not know.
func darkFrame(hwnd uintptr) {
	if pDwmSetWindowAttribute.Find() != nil {
		return
	}
	set := func(attr uintptr, value uint32) {
		pDwmSetWindowAttribute.Call(hwnd, attr, uintptr(unsafe.Pointer(&value)), 4)
	}
	set(19, 1)          // dark title bar, Windows 10 before 20H1
	set(20, 1)          // dark title bar
	set(34, 0x00161310) // border  #101316 (the order is blue, green, red)
	set(35, 0x003D3630) // caption #30363d
	set(36, 0x00ECE9E7) // title   #e7e9ec
}

func panelProc(hwnd, msg, wp, lp uintptr) uintptr {
	switch msg {
	case wmSize:
		if panel.view != nil {
			panel.view.Resize()
		}
		return 0
	case wmMove, wmMoving:
		if panel.view != nil {
			_ = panel.view.NotifyParentWindowPositionChanged()
		}
	case wmActivate:
		if wp&0xffff != 0 && panel.view != nil {
			panel.view.Focus()
			return 0
		}
	case wmGetMinMaxInfo:
		mm := (*minMaxInfo)(unsafe.Pointer(lp))
		w, low := outerSize(panelW, panelMinH, panel.dpi)
		_, high := outerSize(panelW, panelMaxH, panel.dpi)
		mm.MinTrackSize = winPoint{w, low}
		mm.MaxTrackSize = winPoint{w, high}
		return 0
	case wmNcHitTest:
		// the width is fixed: the side edges do not offer to resize
		r, _, _ := pDefWindowProcW.Call(hwnd, msg, wp, lp)
		switch r {
		case htLeft, htRight:
			return htBorder
		case htTopLeft, htTopRight:
			return htTop
		case htBottomLeft, htBottomRight:
			return htBottom
		}
		return r
	case wmDpiChanged:
		// moved to a screen with another scale: Windows suggests the new rectangle
		if d := int32(wp >> 16 & 0xffff); d != 0 {
			panel.dpi = d
		}
		r := (*winRect)(unsafe.Pointer(lp))
		pSetWindowPos.Call(hwnd, 0, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), swpNoZOrder|swpNoActivate)
		return 0
	case wmClose:
		pDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		panel.closed = true
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, msg, wp, lp)
	return r
}

func createPanel(x, y, w, h int32) (uintptr, error) {
	var inst windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &inst)
	class, _ := windows.UTF16PtrFromString(panelClass)
	title, _ := windows.UTF16PtrFromString(panelTitle)
	// the icon built into the program (resource 2), the usual arrow, the colour of the panel
	big, _, _ := pLoadImageW.Call(uintptr(inst), 2, 1, 0, 0, 0x0040|0x8000)
	sw, _, _ := pGetSystemMetrics.Call(49)
	sh, _, _ := pGetSystemMetrics.Call(50)
	small, _, _ := pLoadImageW.Call(uintptr(inst), 2, 1, sw, sh, 0x8000)
	arrow, _, _ := pLoadCursorW.Call(0, 32512)
	brush, _, _ := pCreateSolidBrush.Call(0x002D2823) // #23282d
	wc := wndClassEx{
		WndProc:    windows.NewCallback(panelProc),
		Instance:   inst,
		Icon:       big,
		IconSm:     small,
		Cursor:     arrow,
		Background: brush,
		ClassName:  class,
	}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return 0, err
	}
	hwnd, _, err := pCreateWindowExW.Call(0,
		uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)), panelStyle,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		0, 0, uintptr(inst), 0)
	if hwnd == 0 {
		return 0, err
	}
	return hwnd, nil
}

// focusPanel brings an already open panel to the front.
func focusPanel() bool {
	class, _ := windows.UTF16PtrFromString(panelClass)
	hwnd, _, _ := pFindWindowW.Call(uintptr(unsafe.Pointer(class)), 0)
	if hwnd == 0 {
		return false
	}
	if r, _, _ := pIsIconic.Call(hwnd); r != 0 {
		pShowWindow.Call(hwnd, swRestore)
	}
	pSetForegroundWindow.Call(hwnd)
	return true
}

// closePanel asks the panel window, if one is open, to close. Used when the program is quit from the icon.
func closePanel() {
	class, _ := windows.UTF16PtrFromString(panelClass)
	if hwnd, _, _ := pFindWindowW.Call(uintptr(unsafe.Pointer(class)), 0); hwnd != 0 {
		pPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
}

// embed starts WebView2 inside the window. If the window is closed while WebView2 is still
// starting, the library trips over the missing browser: that is a normal exit, not a failure.
func embed(view *edge.Chromium, hwnd uintptr) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return view.Embed(hwnd)
}

func localAppData() string {
	if dir := os.Getenv("LocalAppData"); dir != "" {
		return dir
	}
	return os.TempDir()
}

// panelLog keeps a short diary of the window in the user's profile: when the window does not
// appear, this file says why.
func panelLog(format string, args ...any) {
	dir := filepath.Join(localAppData(), "Switchyard")
	_ = os.MkdirAll(dir, 0o755)
	path := filepath.Join(dir, "window.log")
	if st, err := os.Stat(path); err == nil && st.Size() > 256<<10 {
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s  %s\r\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
}

// runWindow shows the panel and returns when it is closed.
func runWindow() (code int) {
	runtime.LockOSThread()
	defer func() {
		if r := recover(); r != nil {
			panelLog("сбой окна: %v\r\n%s", r, debug.Stack())
			if !panel.closed {
				code = exitNoWebView
			}
		}
	}()
	name, _ := windows.UTF16PtrFromString(`Local\SwitchyardPanel`)
	if _, err := windows.CreateMutex(nil, false, name); errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		focusPanel()
		return 0
	}
	info, err := uiInfo()
	if err != nil {
		messageBox(serviceDownText)
		return 0
	}
	engine, err := webviewloader.GetInstalledVersion()
	if err != nil || engine == "" {
		panelLog("WebView2 не найден (%v): открываю в браузере", err)
		return exitNoWebView
	}
	profile := filepath.Join(localAppData(), "Switchyard", "webview")
	if err := os.MkdirAll(profile, 0o755); err != nil {
		panelLog("не создать папку %s: %v", profile, err)
		return exitNoWebView
	}
	// until the page is drawn the browser area has the colour of the panel, not white
	_ = os.Setenv("WEBVIEW2_DEFAULT_BACKGROUND_COLOR", "FF23282D")

	x, y, w, h, dpi := placement()
	panel.dpi = dpi
	view := edge.NewChromium()
	view.DataPath = profile
	view.MessageCallback = func(string) {}
	panel.view = view

	hwnd, err := createPanel(x, y, w, h)
	if err != nil {
		panelLog("окно не создано: %v", err)
		return exitNoWebView
	}
	panelLog("окно %s: WebView2 %s, место %d,%d, размер %dx%d, масштаб %d%%", version, engine, x, y, w, h, dpi*100/96)
	if pGetDpiForWindow.Find() == nil {
		// Windows may have put the window on a screen with another scale than expected
		if d, _, _ := pGetDpiForWindow.Call(hwnd); d != 0 && int32(d) != panel.dpi {
			panel.dpi = int32(d)
			w, h = outerSize(panelW, panelH, panel.dpi)
			pSetWindowPos.Call(hwnd, 0, 0, 0, uintptr(w), uintptr(h), swpNoMove|swpNoZOrder|swpNoActivate)
		}
	}
	darkFrame(hwnd)
	pSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoZOrder|swpNoActivate|swpFrameChanged)
	pShowWindow.Call(hwnd, swShow)
	pUpdateWindow.Call(hwnd)
	pSetForegroundWindow.Call(hwnd)

	if !embed(view, hwnd) {
		if panel.closed {
			return 0
		}
		panelLog("WebView2 не запустился: открываю в браузере")
		pDestroyWindow.Call(hwnd)
		return exitNoWebView
	}
	if panel.closed {
		return 0
	}
	view.Resize()
	if s, err := view.GetSettings(); err == nil && s != nil {
		_ = s.PutAreDevToolsEnabled(false)
		_ = s.PutIsStatusBarEnabled(false)
		_ = s.PutIsZoomControlEnabled(false)
	}
	view.Navigate(fmt.Sprintf("http://127.0.0.1:%d/#t=%s", info.Port, info.Token))
	view.Focus()

	var m winMsg
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return 0
}
