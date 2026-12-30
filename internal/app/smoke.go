package app

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hzcht/protator/proxy"
)

const (
	smokeInitialDelay     = time.Minute
	smokeRequestsPerFront = 2
	smokeTimeout          = 20 * time.Second
)

type smokeFront struct {
	name   string
	listen string
	scheme string
}

// smokeLoop periodically exercises the local forward fronts (HTTP, HTTPS,
// SOCKS5) with a couple of real requests each, so a quiet deployment keeps
// fresh serving-path metrics and a broken listener/auth/dial path shows up
// within one interval instead of at the next incident. Disabled by
// server.smoke_url = "off".
func smokeLoop(ctx context.Context, cfg *proxy.Config) {
	defer proxy.RecoverPanic("smoke loop")
	interval := cfg.Server.SmokeInterval.Duration
	if interval <= 0 || strings.EqualFold(strings.TrimSpace(cfg.Server.SmokeURL), "off") {
		return
	}
	delay := smokeInitialDelay
	if interval < delay {
		delay = interval
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			runSmoke(ctx, cfg)
			timer.Reset(interval)
		}
	}
}

func smokeFronts(cfg *proxy.Config) []smokeFront {
	fronts := []smokeFront{
		{name: "http", listen: cfg.Server.Listen, scheme: "http"},
		{name: "https", listen: cfg.Server.ListenHTTPS, scheme: "https"},
	}
	if cfg.Socks5.Enabled {
		fronts = append(fronts, smokeFront{name: "socks5", listen: cfg.Socks5.Listen, scheme: "socks5"})
	}
	return fronts
}

// localListenAddr turns a listen address (including unspecified 0.0.0.0 / ::)
// into a dialable loopback address for the self-smoke.
func localListenAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return ""
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func smokeProxyURL(scheme, addr, auth string) *url.URL {
	u := &url.URL{Scheme: scheme, Host: addr}
	if auth != "" {
		if user, pass, ok := strings.Cut(auth, ":"); ok {
			u.User = url.UserPassword(user, pass)
		}
	}
	return u
}

func runSmoke(ctx context.Context, cfg *proxy.Config) {
	target := strings.TrimSpace(cfg.Server.SmokeURL)
	if target == "" || strings.EqualFold(target, "off") {
		return
	}
	auth := ""
	if len(cfg.Server.ProxyAuth) > 0 {
		auth = cfg.Server.ProxyAuth[0]
	}
	var parts []string
	for _, f := range smokeFronts(cfg) {
		addr := localListenAddr(f.listen)
		if addr == "" {
			continue
		}
		proxyURL := smokeProxyURL(f.scheme, addr, auth)
		ok := 0
		var lastErr error
		for i := 0; i < smokeRequestsPerFront; i++ {
			if err := smokeRequest(ctx, proxyURL, target); err != nil {
				lastErr = err
				continue
			}
			ok++
		}
		parts = append(parts, fmt.Sprintf("%s=%d/%d", f.name, ok, smokeRequestsPerFront))
		if ok == 0 && lastErr != nil {
			msg := lastErr.Error()
			if auth != "" {
				msg = strings.ReplaceAll(msg, auth, "***")
			}
			log.Printf("smoke: front %s failed: %s", f.name, msg)
		}
	}
	if len(parts) > 0 {
		log.Printf("smoke: %s", strings.Join(parts, " "))
	}
}

func smokeRequest(ctx context.Context, proxyURL *url.URL, target string) error {
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- local self-signed front cert; smoke only
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: smokeTimeout, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 500 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
