package app

import (
	"runtime/debug"
	"strings"
	"testing"
)

// parseBuildID is the pure half of the build identity: CI and builders see
// Go's VCS settings, unit-test binaries see none. Pin both ends.
func TestParseBuildID(t *testing.T) {
	id := parseBuildID([]debug.BuildSetting{
		{Key: "vcs.revision", Value: "f66450d0123456789abcdef0123456789abcdef0"},
		{Key: "vcs.time", Value: "2026-12-20T00:30:36Z"},
		{Key: "vcs.modified", Value: "true"},
		{Key: "GOOS", Value: "linux"},
	})
	if id.Commit != "f66450d" {
		t.Errorf("Commit = %q, want the 7-char prefix", id.Commit)
	}
	if id.Date != "2026-12-20" {
		t.Errorf("Date = %q, want YYYY-MM-DD", id.Date)
	}
	if !id.Dirty {
		t.Error("Dirty = false, want true for vcs.modified=true")
	}

	if empty := parseBuildID(nil); empty != (buildID{}) {
		t.Errorf("parseBuildID(nil) = %+v, want zero value", empty)
	}
}

func TestFormatVersion(t *testing.T) {
	if got := formatVersion("0.2.0", buildID{}); got != "0.2.0" {
		t.Errorf("no VCS metadata: %q, want bare semver", got)
	}
	got := formatVersion("0.2.0", buildID{Commit: "f66450d", Date: "2026-12-20", Dirty: false})
	if got != "0.2.0 (f66450d, 2026-12-20)" {
		t.Errorf("clean build: %q", got)
	}
	got = formatVersion("0.2.0", buildID{Commit: "f66450d", Date: "2026-12-20", Dirty: true})
	if got != "0.2.0 (f66450d, 2026-12-20, dirty)" {
		t.Errorf("dirty build: %q", got)
	}
	if got := formatVersion("0.2.0", buildID{Commit: "f66450d"}); got != "0.2.0 (f66450d)" {
		t.Errorf("commit only: %q", got)
	}
}

// /health must report the same identity as -version, in separate machine-
// readable fields so a soak log can match a deployed binary to a tag/commit.
func TestVersionFields(t *testing.T) {
	f := versionFields()
	if f["version"] != protatorVersion {
		t.Errorf("version = %v, want %q", f["version"], protatorVersion)
	}
	for _, k := range []string{"commit", "build_date", "dirty"} {
		if _, ok := f[k]; !ok {
			t.Errorf("versionFields missing %q", k)
		}
	}
	if v, ok := f["dirty"].(bool); !ok || v {
		t.Errorf("dirty = %v, want false in a test build", f["dirty"])
	}
	if !strings.HasPrefix(displayVersion(), protatorVersion) {
		t.Errorf("displayVersion() = %q, want prefix %q", displayVersion(), protatorVersion)
	}
}
