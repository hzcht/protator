package app

import (
	"os"
	"strings"

	"github.com/hzcht/protator/proxy"
)

// applyEnvOverrides layers a small, explicit set of container-onboarding env
// vars over the loaded TOML config. It is intentionally narrow: everything
// else stays file-only, and the override runs before -check/validation so a
// bad env value (for example an empty proxy_auth with a 0.0.0.0 listener)
// fails the same startup checks as the TOML equivalent.
func applyEnvOverrides(cfg *proxy.Config) {
	if cfg == nil {
		return
	}
	get := func(name string) string {
		return strings.TrimSpace(os.Getenv(name))
	}
	if v := get("PROTATOR_HTTP_LISTEN"); v != "" {
		cfg.Server.Listen = v
	}
	if v := get("PROTATOR_HTTPS_LISTEN"); v != "" {
		cfg.Server.ListenHTTPS = v
	}
	if v := get("PROTATOR_ADMIN_LISTEN"); v != "" {
		cfg.Server.AdminListen = v
	}
	if v := get("PROTATOR_ADMIN_TOKEN"); v != "" {
		cfg.Server.AdminToken = v
	}
	if v := get("PROTATOR_SOCKS5_LISTEN"); v != "" {
		cfg.Socks5.Listen = v
	}
	if v := get("PROTATOR_EXPORT_LISTEN"); v != "" {
		cfg.Export.Listen = v
	}
	if v := get("PROTATOR_PROXY_AUTH"); v != "" {
		var users []string
		for _, entry := range strings.Split(v, ",") {
			if entry = strings.TrimSpace(entry); entry != "" {
				users = append(users, entry)
			}
		}
		if len(users) > 0 {
			cfg.Server.ProxyAuth = users
		}
	}
	if v := get("PROTATOR_GEOIP_DB"); v != "" {
		cfg.Checker.GeoIPDBPath = v
	}
	if v := get("PROTATOR_GEOIP_ASN_DB"); v != "" {
		cfg.Checker.GeoIPASNDBPath = v
	}
}
