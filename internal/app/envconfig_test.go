package app

import (
	"testing"

	"github.com/hzcht/protator/proxy"
)

func TestApplyEnvOverrides(t *testing.T) {
	cfg := &proxy.Config{
		Server: proxy.ServerConfig{
			Listen:      "127.0.0.1:8888",
			ListenHTTPS: "127.0.0.1:8443",
			AdminListen: "127.0.0.1:9090",
			AdminToken:  "file-token",
			ProxyAuth:   []string{"file:pass"},
		},
		Socks5: proxy.Socks5Config{Listen: "127.0.0.1:1080"},
		Export: proxy.ExportConfig{Listen: "127.0.0.1:8899"},
	}
	t.Setenv("PROTATOR_HTTP_LISTEN", "0.0.0.0:8888")
	t.Setenv("PROTATOR_HTTPS_LISTEN", "0.0.0.0:8443")
	t.Setenv("PROTATOR_ADMIN_LISTEN", "0.0.0.0:9090")
	t.Setenv("PROTATOR_ADMIN_TOKEN", "env-token")
	t.Setenv("PROTATOR_SOCKS5_LISTEN", "0.0.0.0:1080")
	t.Setenv("PROTATOR_EXPORT_LISTEN", "0.0.0.0:8899")
	t.Setenv("PROTATOR_PROXY_AUTH", " alice:secret , bob:pw ")
	t.Setenv("PROTATOR_GEOIP_DB", "/geoip/City.mmdb")
	t.Setenv("PROTATOR_GEOIP_ASN_DB", "/geoip/ASN.mmdb")
	applyEnvOverrides(cfg)
	if cfg.Server.Listen != "0.0.0.0:8888" || cfg.Server.ListenHTTPS != "0.0.0.0:8443" ||
		cfg.Server.AdminListen != "0.0.0.0:9090" || cfg.Server.AdminToken != "env-token" ||
		cfg.Socks5.Listen != "0.0.0.0:1080" || cfg.Export.Listen != "0.0.0.0:8899" {
		t.Fatalf("listen/token overrides failed: %+v %+v %+v", cfg.Server, cfg.Socks5, cfg.Export)
	}
	if len(cfg.Server.ProxyAuth) != 2 || cfg.Server.ProxyAuth[0] != "alice:secret" || cfg.Server.ProxyAuth[1] != "bob:pw" {
		t.Fatalf("proxy_auth = %v", cfg.Server.ProxyAuth)
	}
	if cfg.Checker.GeoIPDBPath != "/geoip/City.mmdb" || cfg.Checker.GeoIPASNDBPath != "/geoip/ASN.mmdb" {
		t.Fatalf("geoip = %q / %q", cfg.Checker.GeoIPDBPath, cfg.Checker.GeoIPASNDBPath)
	}

	// Empty env leaves the file values untouched.
	cfg2 := &proxy.Config{Server: proxy.ServerConfig{Listen: "127.0.0.1:8888", ProxyAuth: []string{"keep:me"}}}
	for _, k := range []string{
		"PROTATOR_HTTP_LISTEN", "PROTATOR_HTTPS_LISTEN", "PROTATOR_ADMIN_LISTEN",
		"PROTATOR_ADMIN_TOKEN", "PROTATOR_SOCKS5_LISTEN", "PROTATOR_EXPORT_LISTEN",
		"PROTATOR_PROXY_AUTH", "PROTATOR_GEOIP_DB", "PROTATOR_GEOIP_ASN_DB",
	} {
		t.Setenv(k, "")
	}
	applyEnvOverrides(cfg2)
	if cfg2.Server.Listen != "127.0.0.1:8888" || len(cfg2.Server.ProxyAuth) != 1 || cfg2.Server.ProxyAuth[0] != "keep:me" {
		t.Fatalf("empty env changed config: %+v", cfg2.Server)
	}
}
