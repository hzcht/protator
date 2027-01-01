// Package config embeds the shipped default configuration and source data so a
// release binary runs standalone without a repository checkout.
package config

import _ "embed"

// DefaultTOML is the shipped config/config.toml.
//
//go:embed config.toml
var DefaultTOML []byte

// DefaultSites is the shipped config/sites.txt.
//
//go:embed sites.txt
var DefaultSites string

// DefaultRegexp is the shipped config/regexp.txt.
//
//go:embed regexp.txt
var DefaultRegexp string

// DefaultCheckers is the shipped config/checkers.toml.
//
//go:embed checkers.toml
var DefaultCheckers []byte
