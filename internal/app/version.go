package app

import (
	"fmt"
	"runtime/debug"
)

// protatorVersion is the semver release the tree is being tagged as. It is the
// single hand-maintained version number: `git tag vX.Y.Z` is checked against
// this const in CI (`release` job in .github/workflows/ci.yml), and the bump
// lands in the same commit as the CHANGELOG release cut.
const protatorVersion = "0.2.0-rc.1"

// buildID is the VCS identity Go embeds when building from a git checkout.
// It is why two binaries with the same protatorVersion are still tellable
// apart without a second hand-maintained constant or ldflags.
type buildID struct {
	Commit string // short VCS revision, 7 hex chars
	Date   string // YYYY-MM-DD from vcs.time
	Dirty  bool   // working tree had uncommitted changes at build time
}

// parseBuildID reads the VCS settings of a debug.BuildInfo. Unit-test binaries
// and module-cache builds carry none of them: that yields the zero buildID and
// displayVersion degrades to the bare semver.
func parseBuildID(settings []debug.BuildSetting) buildID {
	var id buildID
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			id.Commit = s.Value
			if len(id.Commit) > 7 {
				id.Commit = id.Commit[:7]
			}
		case "vcs.time":
			if len(s.Value) >= 10 {
				id.Date = s.Value[:10]
			}
		case "vcs.modified":
			id.Dirty = s.Value == "true"
		}
	}
	return id
}

func readBuildID() buildID {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return buildID{}
	}
	return parseBuildID(info.Settings)
}

// displayVersion renders "X.Y.Z (commit, date, dirty)" for -version and
// /health. The first token stays the bare semver so scripts can cut on it;
// without VCS metadata only the semver is printed.
func displayVersion() string {
	return formatVersion(protatorVersion, readBuildID())
}

func formatVersion(version string, id buildID) string {
	if id.Commit == "" {
		return version
	}
	s := fmt.Sprintf("%s (%s", version, id.Commit)
	if id.Date != "" {
		s += ", " + id.Date
	}
	if id.Dirty {
		s += ", dirty"
	}
	return s + ")"
}

// versionFields are the /health keys that identify the running binary. They
// let a soak log or an operator prove which commit is in production.
func versionFields() map[string]interface{} {
	id := readBuildID()
	return map[string]interface{}{
		"version":    protatorVersion,
		"commit":     id.Commit,
		"build_date": id.Date,
		"dirty":      id.Dirty,
	}
}
