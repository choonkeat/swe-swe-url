package version

import (
	"testing"
	"time"
)

func TestLastCommitFromLdflags(t *testing.T) {
	old := CommitTime
	defer func() { CommitTime = old }()
	CommitTime = "2026-11-25T18:04:05+08:00"
	want := time.Date(2026, 11, 25, 10, 4, 5, 0, time.UTC)
	if got := LastCommit(); !got.Equal(want) || got.Location() != time.UTC {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestLastCommitIgnoresGarbage(t *testing.T) {
	old := CommitTime
	defer func() { CommitTime = old }()
	CommitTime = "not a time"
	// Falls back to the VCS stamp, which test binaries don't carry.
	if got := LastCommit(); !got.IsZero() {
		t.Errorf("got %v, want zero", got)
	}
}
