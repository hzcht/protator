package proxy

import (
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
	configembed "github.com/hzcht/protator/config"
)

const (
	embeddedConfigPath   = "config/config.toml"
	embeddedSitesPath    = "config/sites.txt"
	embeddedRegexpPath   = "config/regexp.txt"
	embeddedCheckersPath = "config/checkers.toml"
)

// IsEmbeddedDefaultPath reports whether path is one of the shipped defaults
// that the binary can serve from its embedded copy when the file is absent.
func IsEmbeddedDefaultPath(path string) bool {
	switch normalizeDefaultPath(path) {
	case embeddedConfigPath, embeddedSitesPath, embeddedRegexpPath, embeddedCheckersPath:
		return true
	}
	return false
}

// normalizeDefaultPath compares default paths slash-insensitively across OSes
// (filepath.Clean turns "config/sites.txt" into `config\sites.txt` on Windows).
func normalizeDefaultPath(path string) string {
	return filepath.ToSlash(filepath.Clean(path))
}

func embeddedLines(text string) []string {
	raw := strings.Split(text, "\n")
	out := make([]string, 0, len(raw))
	for _, l := range raw {
		if l = cleanLine(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// DefaultConfig returns the built-in default configuration parsed from the
// embedded config.toml. It lets library users call the Checker and Validate
// without shipping config files; data paths stay relative to the working dir.
func DefaultConfig() (*Config, error) {
	cfg := &Config{path: embeddedConfigPath}
	if _, err := toml.Decode(string(configembed.DefaultTOML), cfg); err != nil {
		return nil, err
	}
	if err := cfg.fillDefaults(); err != nil {
		return nil, err
	}
	return cfg, nil
}
