package webui

import (
	"crypto/tls"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
)

// ProbeResult is what an HTTP(S) probe of one ip:port found.
type ProbeResult struct {
	Reached     bool   // something answered HTTP
	Scheme      string // "https" or "http" of the best answer
	Path        string // "/" or "/login"
	Status      int
	ContentType string
	HTML        bool // the answer was an HTML page
}

// LooksLikeUI reports whether the answer is a browser-facing page: HTML with
// a success, redirect-terminal or auth-required status.
func (r ProbeResult) LooksLikeUI() bool {
	return r.Reached && r.HTML && okStatus(r.Status)
}

func okStatus(code int) bool {
	return (code >= 200 && code < 400) || code == http.StatusUnauthorized || code == http.StatusForbidden
}

// Prober probes one ip:port for an HTTP(S) answer.
type Prober interface {
	Probe(ip string, port int) ProbeResult
}

// HTTPProber probes over the network. It tries HTTPS then HTTP, and "/" then
// "/login". Certificates are not verified: homelab guests commonly serve
// self-signed certs, and nothing sensitive is sent.
type HTTPProber struct {
	Timeout time.Duration
}

// Probe implements Prober.
func (p HTTPProber) Probe(ip string, port int) ProbeResult {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	var best ProbeResult
	for _, scheme := range []string{"https", "http"} {
		client := newClient(scheme, timeout)
		root, ok := probeOnce(client, scheme, ip, port, "/")
		if !ok {
			continue // nothing speaks this scheme here
		}
		if root.LooksLikeUI() {
			return root
		}
		if login, ok := probeOnce(client, scheme, ip, port, "/login"); ok && login.LooksLikeUI() {
			return login
		}
		if !best.Reached {
			best = root
		}
		// A 400 often means "plain HTTP sent to an HTTPS port" (or the
		// reverse): try the other scheme. Anything else is a real answer.
		if root.Status != http.StatusBadRequest {
			return best
		}
	}
	return best
}

func newClient(scheme string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:                 nil, // guests are local: never route probes through a proxy
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	if scheme == "https" {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // see HTTPProber
	}
	return &http.Client{
		Timeout:   2 * timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			// Follow only redirects that stay on the same guest.
			if req.URL.Hostname() != via[0].URL.Hostname() {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func probeOnce(c *http.Client, scheme, ip string, port int, path string) (ProbeResult, bool) {
	url := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(ip, fmt.Sprint(port)), path)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return ProbeResult{}, false
	}
	req.Header.Set("User-Agent", "pct-svcmap")
	req.Header.Set("Accept", "text/html,*/*;q=0.5")
	resp, err := c.Do(req)
	if err != nil {
		return ProbeResult{}, false
	}
	defer resp.Body.Close()

	ctype := resp.Header.Get("Content-Type")
	head := make([]byte, 512)
	n, _ := io.ReadFull(resp.Body, head)
	head = head[:n]
	if ctype == "" && n > 0 {
		ctype = http.DetectContentType(head)
	}
	return ProbeResult{
		Reached:     true,
		Scheme:      scheme,
		Path:        path,
		Status:      resp.StatusCode,
		ContentType: ctype,
		HTML:        isHTML(ctype, head),
	}, true
}

func isHTML(ctype string, head []byte) bool {
	if mt, _, err := mime.ParseMediaType(ctype); err == nil &&
		(mt == "text/html" || mt == "application/xhtml+xml") {
		return true
	}
	// Some servers mislabel; trust an obvious HTML body.
	h := strings.ToLower(strings.TrimSpace(string(head)))
	return strings.HasPrefix(h, "<!doctype html") || strings.HasPrefix(h, "<html")
}
