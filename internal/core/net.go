package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// RealNet talks to the real network. The same code runs on every system.
type RealNet struct {
	probe  *http.Client // through the probe SOCKS of sing-box, which is bound to the tunnel
	tunnel *http.Client // the same route, with certificate checks, for downloads
	plain  *http.Client // like any program

	directPort int // the SOCKS of sing-box that always goes past the VPN
	directUser string
}

func NewRealNet(probePort, directPort int, directUser string) *RealNet {
	socks, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", probePort))
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &RealNet{
		directPort: directPort, directUser: directUser,
		probe: &http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: noRedirect,
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(socks),
				DisableKeepAlives: true, // every probe must open a new connection through the tunnel
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			},
		},
		tunnel: &http.Client{
			Timeout:   90 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(socks), DisableKeepAlives: true},
		},
		plain: &http.Client{
			Timeout:       7 * time.Second,
			CheckRedirect: noRedirect,
			Transport: &http.Transport{
				Proxy:             nil, // never through a system proxy
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			},
		},
	}
}

var ipLineRe = regexp.MustCompile(`(?m)^ip=(\S+)$`)

func get(ctx context.Context, client *http.Client, target string, max int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "Switchyard")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(body)) > max {
		return nil, resp.StatusCode, errors.New("ответ слишком большой")
	}
	return body, resp.StatusCode, nil
}

// ProbeTunnel: any HTTP answer through the tunnel means it is alive. Addresses are used instead of names
// so that the result does not depend on DNS.
func (n *RealNet) ProbeTunnel(ctx context.Context) (string, bool) {
	if body, _, err := get(ctx, n.probe, urlTrace, 4096); err == nil {
		if m := ipLineRe.FindSubmatch(body); m != nil {
			return string(m[1]), true
		}
		return "", true
	}
	if _, _, err := get(ctx, n.probe, "https://8.8.8.8/", 1<<20); err == nil {
		return "", true
	}
	return "", false
}

func (n *RealNet) CheckURL(ctx context.Context, target string) bool {
	_, _, err := get(ctx, n.plain, target, 1<<20)
	return err == nil
}

// Services that answer with the caller's address as plain text. They are asked in turn through the
// "direct" SOCKS of sing-box, so the request leaves the computer past the VPN whatever the lists say.
var ipEcho = []string{
	"https://api.ipify.org",
	"https://checkip.amazonaws.com",
	"https://ifconfig.me/ip",
	"https://ident.me",
	"https://2ip.ru",
}

// publicIPv4 accepts only an address a site on the internet could really see.
func publicIPv4(text string) string {
	ip := net.ParseIP(strings.TrimSpace(text))
	if ip == nil || ip.To4() == nil {
		return ""
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return ""
	}
	if v4 := ip.To4(); v4[0] == 100 && v4[1]&0xc0 == 64 { // 100.64.0.0/10, carrier NAT
		return ""
	}
	return ip.To4().String()
}

// DirectIP asks which address sites see when the request goes past the VPN.
func (n *RealNet) DirectIP(ctx context.Context, secret string) string {
	proxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", n.directPort)}
	if secret != "" {
		proxy.User = url.UserPassword(n.directUser, secret)
	}
	client := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
	}
	for _, target := range ipEcho {
		if ctx.Err() != nil {
			return ""
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/8.5.0") // these services answer a command-line client with the bare address
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		if ip := publicIPv4(string(body)); ip != "" {
			return ip
		}
	}
	return ""
}

func (n *RealNet) FetchViaTunnel(ctx context.Context, target string, max int64) ([]byte, error) {
	body, code, err := get(ctx, n.tunnel, target, max)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("сервер ответил кодом %d", code)
	}
	return body, nil
}

func (n *RealNet) Resolve(ctx context.Context, host string) (string, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", strings.TrimSpace(host))
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	if len(ips) > 0 {
		return ips[0].String(), nil
	}
	return "", errors.New("адрес не найден")
}
