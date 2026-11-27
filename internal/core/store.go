package core

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"switchyard/internal/lists"
)

// Settings is what the service remembers between restarts.
type Settings struct {
	Desired    bool      `json:"desired"` // the user wants the VPN on
	Mode       string    `json:"mode"`    // strict or soft
	ServerHost string    `json:"serverHost"`
	ServerIP   string    `json:"serverIp"`
	ServerPort int       `json:"serverPort"`
	Addresses  []string  `json:"addresses"`
	AWGParams  int       `json:"awgParams"`
	AWGGen     int       `json:"awgGen"` // which AmneziaWG the config is for: 0 unknown or plain, 1, 2 or 3
	ConfName   string    `json:"confName"`
	ImportedAt time.Time `json:"importedAt"`
	Template   int       `json:"template"` // version of the routing part the config was built with

	// The three switches are stored as "off" flags, so a settings file written by an older
	// version reads as before: kill switch on, split on, everything else into the VPN.
	KillSwitchOff bool   `json:"killSwitchOff"`
	SplitOff      bool   `json:"splitOff"`
	RestDirect    bool   `json:"restDirect"`
	Secret        string `json:"secret"` // password of the local SOCKS that goes past the VPN
}

const (
	ModeStrict = "strict"
	ModeSoft   = "soft"
)

// Store knows where everything lives inside the data folder.
type Store struct{ Dir string }

func (s Store) Config() string     { return filepath.Join(s.Dir, "config.json") }
func (s Store) ConfigNew() string  { return filepath.Join(s.Dir, "config.new.json") }
func (s Store) ConfigPrev() string { return filepath.Join(s.Dir, "config.prev.json") }
func (s Store) Rules() string      { return filepath.Join(s.Dir, "rules") }
func (s Store) Public() string     { return filepath.Join(s.Dir, "public") }
func (s Store) UIInfo() string     { return filepath.Join(s.Dir, "public", "ui.json") }
func (s Store) settings() string   { return filepath.Join(s.Dir, "settings.json") }
func (s Store) lists() string      { return filepath.Join(s.Dir, "lists.json") }

// LogFile returns the path of a log by its short name.
func (s Store) LogFile(name string) string {
	switch name {
	case "service":
		return filepath.Join(s.Dir, "switchyard.log")
	case "firewall":
		return filepath.Join(s.Dir, "firewall.log")
	case "singbox":
		return filepath.Join(s.Dir, "box.log")
	}
	return ""
}

func (s Store) HasConfig() bool {
	st, err := os.Stat(s.Config())
	return err == nil && st.Size() > 0
}

func (s Store) LoadSettings() Settings {
	set := Settings{Mode: ModeStrict}
	if data, err := os.ReadFile(s.settings()); err == nil {
		_ = json.Unmarshal(data, &set)
	}
	if set.Mode != ModeSoft {
		set.Mode = ModeStrict
	}
	return set
}

func (s Store) SaveSettings(set Settings) error {
	data, err := json.MarshalIndent(set, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.settings(), data, 0o600)
}

func (s Store) LoadLists() map[string][]string {
	out := lists.Defaults()
	if data, err := os.ReadFile(s.lists()); err == nil {
		var saved map[string][]string
		if json.Unmarshal(data, &saved) == nil {
			for _, kind := range lists.Kinds {
				if v, ok := saved[kind]; ok {
					if v == nil {
						v = []string{}
					}
					out[kind] = v
				}
			}
		}
	}
	return out
}

func (s Store) SaveLists(l map[string][]string) error {
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.lists(), data, 0o600)
}

// writeFileAtomic writes next to the target and renames, so a crash never leaves half a file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// tailFile returns up to max bytes from the end of a file, starting at a line boundary.
func tailFile(path string, max int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	start := int64(0)
	if st.Size() > max {
		start = st.Size() - max
	}
	buf := make([]byte, st.Size()-start)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return ""
	}
	if start > 0 {
		for i, b := range buf {
			if b == '\n' {
				buf = buf[i+1:]
				break
			}
		}
	}
	return string(buf)
}

// Logger appends lines to the service log. The file is opened for each line so that nothing holds it.
type Logger struct {
	mu   sync.Mutex
	path string
	now  func() time.Time
}

func NewLogger(path string) *Logger { return &Logger{path: path, now: time.Now} }

func (l *Logger) Printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, err := os.Stat(l.path); err == nil && st.Size() > 1<<20 {
		os.Remove(l.path + ".old")
		os.Rename(l.path, l.path+".old")
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	fmt.Fprintf(f, "%s  %s\r\n", l.now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
	f.Close()
}

// MigrateFrom brings the server config, settings and lists over from the data folder of the
// previous program (VPNKit) when this one has no config yet. The VPN starts switched off:
// the old program's kill switch was removed together with it.
func MigrateFrom(oldDir, newDir string) (bool, error) {
	from, to := Store{Dir: oldDir}, Store{Dir: newDir}
	if to.HasConfig() || !from.HasConfig() {
		return false, nil
	}
	if err := os.MkdirAll(newDir, 0o755); err != nil {
		return false, err
	}
	if err := copyFile(from.Config(), to.Config()); err != nil {
		return false, err
	}
	set := from.LoadSettings()
	set.Desired = false
	set.Template = 0 // the routing part will be rebuilt on first start
	if err := to.SaveSettings(set); err != nil {
		return false, err
	}
	if _, err := os.Stat(from.lists()); err == nil {
		if err := to.SaveLists(from.LoadLists()); err != nil {
			return false, err
		}
	}
	return true, nil
}
