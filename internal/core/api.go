package core

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// UIInfo is what the tray app needs to reach the service. The file is readable by ordinary users.
type UIInfo struct {
	Port  int    `json:"port"`
	Token string `json:"token"`
}

const DefaultPort = 17890

var tokenRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ReadUIInfo reads the port and token written by the service.
func ReadUIInfo(path string) (UIInfo, error) {
	var info UIInfo
	data, err := os.ReadFile(path)
	if err != nil {
		return info, err
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return info, err
	}
	if info.Port < 1 || info.Port > 65535 || !tokenRe.MatchString(info.Token) {
		return info, errors.New("ui.json повреждён")
	}
	return info, nil
}

// Server is the local API and the interface, bound to 127.0.0.1 only.
type Server struct {
	ctl   *Controller
	ui    fs.FS
	token string
	port  int
	ln    net.Listener
	http  *http.Server
}

// NewServer picks a port (the usual one or the next free), keeps the previous token if there is one,
// and writes both where the tray app can read them.
func NewServer(ctl *Controller, ui fs.FS) (*Server, error) {
	s := &Server{ctl: ctl, ui: ui}
	infoPath := ctl.Store().UIInfo()
	if old, err := ReadUIInfo(infoPath); err == nil {
		s.token = old.Token
	} else {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		s.token = hex.EncodeToString(buf)
	}
	var lastErr error
	for p := DefaultPort; p < DefaultPort+20; p++ {
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			s.ln, s.port = ln, p
			break
		}
		lastErr = err
	}
	if s.ln == nil {
		return nil, fmt.Errorf("не удалось открыть локальный порт: %w", lastErr)
	}
	data, _ := json.Marshal(UIInfo{Port: s.port, Token: s.token})
	if err := os.MkdirAll(ctl.Store().Public(), 0o755); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(infoPath, data, 0o644); err != nil {
		return nil, err
	}
	s.http = &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second}
	return s, nil
}

func (s *Server) Port() int     { return s.port }
func (s *Server) Token() string { return s.token }

// URL is the address of the interface with the token in the fragment (the fragment never reaches any server or log).
func (s *Server) URL() string { return fmt.Sprintf("http://127.0.0.1:%d/#t=%s", s.port, s.token) }

func (s *Server) Serve() error {
	err := s.http.Serve(s.ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Close() { _ = s.http.Close() }

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	api := func(pattern string, h func(w http.ResponseWriter, r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !s.authorized(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Окно устарело. Закрой его и открой снова через значок Switchyard возле часов."})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			out, err := h(w, r)
			if err != nil {
				var ue UserError
				code := http.StatusInternalServerError
				if errors.As(err, &ue) {
					code = http.StatusBadRequest
				}
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
			if out == nil {
				out = map[string]bool{"ok": true}
			}
			writeJSON(w, http.StatusOK, out)
		})
	}

	api("GET /api/state", func(w http.ResponseWriter, r *http.Request) (any, error) { return s.ctl.State(), nil })
	api("POST /api/connect", func(w http.ResponseWriter, r *http.Request) (any, error) { return nil, s.ctl.Connect() })
	api("POST /api/disconnect", func(w http.ResponseWriter, r *http.Request) (any, error) { return nil, s.ctl.Disconnect() })
	api("POST /api/config", func(w http.ResponseWriter, r *http.Request) (any, error) {
		var in struct{ Name, Text string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		return s.ctl.ImportConfig(in.Name, in.Text)
	})
	api("DELETE /api/config", func(w http.ResponseWriter, r *http.Request) (any, error) { return nil, s.ctl.RemoveConfig() })
	api("GET /api/lists", func(w http.ResponseWriter, r *http.Request) (any, error) { return s.ctl.Lists(), nil })
	api("PUT /api/lists/{kind}", func(w http.ResponseWriter, r *http.Request) (any, error) {
		var in struct{ Entries []string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		out, err := s.ctl.SetList(r.PathValue("kind"), in.Entries)
		if err != nil {
			return nil, err
		}
		return map[string][]string{"entries": out}, nil
	})
	api("POST /api/route", func(w http.ResponseWriter, r *http.Request) (any, error) {
		var in struct{ What, Value, Track string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		return s.ctl.SetRoute(in.What, in.Value, in.Track)
	})
	api("GET /api/processes", func(w http.ResponseWriter, r *http.Request) (any, error) {
		p, err := s.ctl.Processes()
		if p == nil {
			p = []ProcessInfo{}
		}
		return p, err
	})
	// Any subset of the switches may be sent; the answer is the state after the change.
	api("PUT /api/settings", func(w http.ResponseWriter, r *http.Request) (any, error) {
		var in struct {
			Mode       *string `json:"mode"`
			KillSwitch *bool   `json:"killSwitch"`
			Split      *bool   `json:"split"`
			Rest       *string `json:"rest"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		if in.Mode != nil {
			if err := s.ctl.SetMode(*in.Mode); err != nil {
				return nil, err
			}
		}
		if in.KillSwitch != nil {
			if err := s.ctl.SetKillSwitch(*in.KillSwitch); err != nil {
				return nil, err
			}
		}
		if in.Split != nil || in.Rest != nil {
			if err := s.ctl.SetRouting(in.Split, in.Rest); err != nil {
				return nil, err
			}
		}
		return s.ctl.State(), nil
	})
	// Used by the self-test: a staged outage of the VPN server.
	api("POST /api/drill", func(w http.ResponseWriter, r *http.Request) (any, error) {
		var in struct{ On bool }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		if err := s.ctl.SetDrill(in.On); err != nil {
			return nil, err
		}
		return s.ctl.State(), nil
	})
	api("PUT /api/config/name", func(w http.ResponseWriter, r *http.Request) (any, error) {
		var in struct{ Name string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		name, err := s.ctl.RenameConfig(in.Name)
		if err != nil {
			return nil, err
		}
		return map[string]string{"name": name}, nil
	})
	api("GET /api/routes/export", func(w http.ResponseWriter, r *http.Request) (any, error) { return s.ctl.ExportRoutes(), nil })
	api("POST /api/routes/import", func(w http.ResponseWriter, r *http.Request) (any, error) {
		var in struct{ Text string }
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		return s.ctl.ImportRoutes(in.Text)
	})
	api("GET /api/geo/view", func(w http.ResponseWriter, r *http.Request) (any, error) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		return s.ctl.Geo(r.URL.Query().Get("kind"), r.URL.Query().Get("q"), limit)
	})
	api("POST /api/geo", func(w http.ResponseWriter, r *http.Request) (any, error) { return nil, s.ctl.UpdateGeo() })
	api("GET /api/logs", func(w http.ResponseWriter, r *http.Request) (any, error) {
		path := s.ctl.Store().LogFile(r.URL.Query().Get("name"))
		if path == "" {
			return nil, userErr("Неизвестный журнал")
		}
		return map[string]string{"text": tailFile(path, 64<<10)}, nil
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "нет такого адреса"})
	})

	files := http.FileServer(http.FS(s.ui))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		files.ServeHTTP(w, r)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only requests addressed to this very address are served: a web page that points
		// some other name at 127.0.0.1 gets nothing.
		if !s.goodHost(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) goodHost(host string) bool {
	return host == fmt.Sprintf("127.0.0.1:%d", s.port) || host == fmt.Sprintf("localhost:%d", s.port)
}

// authorized: the token header must match, and a browser request must come from our own page.
func (s *Server) authorized(r *http.Request) bool {
	got := r.Header.Get("X-Switchyard-Token")
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		if origin != fmt.Sprintf("http://127.0.0.1:%d", s.port) && origin != fmt.Sprintf("http://localhost:%d", s.port) {
			return false
		}
	}
	return true
}

func readJSON(r *http.Request, into any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return userErr("Ожидается JSON")
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return userErr("Слишком большой запрос")
	}
	if err := json.Unmarshal(data, into); err != nil {
		return userErr("Неверный запрос")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
