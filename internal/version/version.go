// Package version reports when the running binary's source was last
// committed, as a human-readable stand-in for a version number.
package version

import (
	"runtime/debug"
	"time"
)

// CommitTime is the last commit's time in RFC 3339, set at build time:
//
//	go build -ldflags "-X github.com/choonkeat/swe-swe-url/internal/version.CommitTime=$(git log -1 --format=%cI)"
//
// Docker builds have no .git, so the Dockerfile passes it in as a build arg.
var CommitTime string

// LastCommit returns the commit time from CommitTime, falling back to the
// VCS stamp Go embeds when built inside a git checkout. Zero if unknown.
func LastCommit() time.Time {
	if t, err := time.Parse(time.RFC3339, CommitTime); err == nil {
		return t.UTC()
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.time" {
				if t, err := time.Parse(time.RFC3339, s.Value); err == nil {
					return t.UTC()
				}
			}
		}
	}
	return time.Time{}
}
