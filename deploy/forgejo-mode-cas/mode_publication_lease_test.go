// Copyright 2026 GetOPIR contributors. All rights reserved.
// SPDX-License-Identifier: MIT

package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestModePublicationExpectedRef(t *testing.T) {
	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	run := func(directory string, args ...string) string {
		t.Helper()
		command := exec.CommandContext(t.Context(), "git", append([]string{"-C", directory, "-c", "user.name=Mode publication test", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgSign=false"}, args...)...)
		command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("fixture git %v: %v: %s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	run(root, "init", "--bare", remote)
	run(remote, "config", "core.hooksPath", filepath.Join(remote, "hooks"))
	run(root, "init", work)
	commits := make([]string, 0, 4)
	for _, message := range []string{"base", "expected", "candidate", "later"} {
		run(work, "commit", "--allow-empty", "-m", message)
		commits = append(commits, run(work, "rev-parse", "HEAD"))
	}
	if err := Push(t.Context(), work, PushOptions{Remote: remote, Branch: commits[3] + ":refs/heads/main"}); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name, observed, expected, candidate string
		accepted bool
	}{
		{"exact", commits[1], commits[1], commits[2], true},
		{"advanced", commits[2], commits[1], commits[3], false},
		{"rewound", commits[0], commits[1], commits[2], false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			run(remote, "update-ref", "refs/heads/main", scenario.observed)
			expected := scenario.expected
			err := Push(t.Context(), work, PushOptions{Remote: remote, Branch: scenario.candidate + ":refs/heads/main", ExpectedRemoteCommit: &expected})
			if (err == nil) != scenario.accepted {
				t.Fatalf("accepted=%t, error=%v", scenario.accepted, err)
			}
			if !scenario.accepted && !IsErrPushOutOfDate(err) {
				t.Fatalf("expected a typed reference conflict, got %v", err)
			}
			want := scenario.observed
			if scenario.accepted { want = scenario.candidate }
			if got := run(remote, "rev-parse", "refs/heads/main"); got != want {
				t.Fatalf("destination=%s, want %s", got, want)
			}
		})
	}
	empty := ""
	if err := Push(t.Context(), work, PushOptions{Remote: remote, Branch: commits[2] + ":refs/heads/new", ExpectedRemoteCommit: &empty}); err != nil {
		t.Fatal(err)
	}
	if err := Push(t.Context(), work, PushOptions{Remote: remote, Branch: commits[3] + ":refs/heads/new", ExpectedRemoteCommit: &empty}); !IsErrPushOutOfDate(err) {
		t.Fatalf("a concurrent new branch must produce a typed reference conflict, got %v", err)
	}
	if got := run(remote, "rev-parse", "refs/heads/new"); got != commits[2] {
		t.Fatal("new branch changed after refused publication")
	}
}

func TestModePublicationExpectedRefTypeChangeStatus(t *testing.T) {
	status := NewCommitFileStatus()
	parseCommitFileStatus(status, strings.NewReader("M\x00executable\x00T\x00link\x00"))
	if strings.Join(status.Modified, ",") != "executable,link" || len(status.Added) != 0 || len(status.Removed) != 0 {
		t.Fatalf("mode and file-type changes must both be reported as modified: %+v", status)
	}
}
