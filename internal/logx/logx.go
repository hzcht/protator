// Package logx controls optional verbose logging without pulling a logging
// framework into the proxy package. The default logger stays the standard
// logger, so existing file sinks, timestamps and stderr mirroring keep working.
package logx

import (
	"log"
	"sync/atomic"
)

var debug atomic.Bool

// SetDebug enables or disables per-site/per-candidate/per-dial debug lines.
func SetDebug(enabled bool) { debug.Store(enabled) }

// Debug reports whether verbose logging is enabled.
func Debug() bool { return debug.Load() }

// Debugf writes a verbose line only when debug logging is enabled. The
// "debug:" prefix makes the level obvious in a mixed log file.
func Debugf(format string, args ...any) {
	if debug.Load() {
		log.Printf("debug: "+format, args...)
	}
}
