// Copyright 2026 GetOPIR contributors. All rights reserved.
// SPDX-License-Identifier: MIT

package git

import (
    "context"
    "os"
    "os/exec"
    "path/filepath"
    "strings"
    "testing"
    "time"
)

type modePublicationRaceFixture struct {
    remote, work string
    base, candidate, concurrent string
    env []string
}

func newModePublicationRaceFixture(t *testing.T) modePublicationRaceFixture {
    t.Helper()
    root := t.TempDir()
    f := modePublicationRaceFixture{
        remote: filepath.Join(root, "remote.git"),
        work: filepath.Join(root, "work"),
        env: append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull),
    }
    f.run(t, root, "init", "--bare", f.remote)
    f.run(t, root, "init", f.work)
    var commits []string
    for _, message := range []string{"base", "candidate", "concurrent"} {
        f.run(t, f.work, "commit", "--allow-empty", "-m", message)
        commits = append(commits, f.run(t, f.work, "rev-parse", "HEAD"))
    }
    f.base, f.candidate, f.concurrent = commits[0], commits[1], commits[2]
    f.run(t, f.work, "push", f.remote, f.concurrent+":refs/heads/seed")
    f.run(t, f.remote, "config", "core.hooksPath", filepath.Join(f.remote, "hooks"))
    return f
}

func (f modePublicationRaceFixture) run(t *testing.T, directory string, args ...string) string {
    t.Helper()
    command := exec.CommandContext(t.Context(), "git", append([]string{
        "-C", directory, "-c", "user.name=Mode publication test", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgSign=false",
    }, args...)...)
    command.Env = f.env
    output, err := command.CombinedOutput()
    if err != nil { t.Fatalf("fixture git %v: %v: %s", args, err, output) }
    return strings.TrimSpace(string(output))
}

func (f modePublicationRaceFixture) hook(t *testing.T, script string) {
    t.Helper()
    if err := os.WriteFile(filepath.Join(f.remote, "hooks", "pre-receive"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
        t.Fatal(err)
    }
}

func TestModePublicationExpectedRefReceiveRace(t *testing.T) {
    for _, create := range []bool{false, true} {
        name := "changed-after-advertisement"
        if create { name = "created-after-advertisement" }
        t.Run(name, func(t *testing.T) {
            f := newModePublicationRaceFixture(t)
            ref := "refs/heads/main"
            expected := f.base
            if create { expected = "" } else { f.run(t, f.remote, "update-ref", ref, f.base) }
            f.hook(t, ": > mode-publication-entered\nwhile ! test -f mode-publication-release; do sleep 0.02; done\nexit 0\n")
            ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
            t.Cleanup(cancel)
            done := make(chan error, 1)
            completed := false
            release := func() error {
                return os.WriteFile(filepath.Join(f.remote, "mode-publication-release"), []byte("release\n"), 0o600)
            }
            t.Cleanup(func() {
                if err := release(); err != nil { t.Errorf("release receive hook: %v", err) }
                if completed { return }
                cancel()
                timer := time.NewTimer(10*time.Second)
                defer timer.Stop()
                select {
                case <-done:
                case <-timer.C: t.Error("owned Git push did not exit after hook release and cancellation")
                }
            })
            go func() {
                done <- Push(ctx, f.work, PushOptions{
                    Remote: f.remote, Branch: f.candidate+":"+ref,
                    ExpectedRemoteCommit: &expected, Env: f.env,
                })
            }()
            ticker := time.NewTicker(10*time.Millisecond)
            defer ticker.Stop()
            entered := filepath.Join(f.remote, "mode-publication-entered")
            for {
                if _, err := os.Stat(entered); err == nil { break
                } else if !os.IsNotExist(err) { t.Fatal(err) }
                select {
                case err := <-done:
                    completed = true
                    t.Fatalf("push finished before receive-hook barrier: %v", err)
                case <-ctx.Done(): t.Fatal("receive-hook barrier: ", ctx.Err())
                case <-ticker.C:
                }
            }
            if create {
                f.run(t, f.remote, "update-ref", ref, f.concurrent)
            } else {
                f.run(t, f.remote, "update-ref", ref, f.concurrent, f.base)
            }
            if err := release(); err != nil { t.Fatal(err) }
            select {
            case err := <-done:
                completed = true
                if !IsErrPushOutOfDate(err) { t.Fatalf("expected typed ref conflict after advertisement, got %v", err) }
            case <-ctx.Done(): t.Fatal("Git push completion: ", ctx.Err())
            }
            if got := f.run(t, f.remote, "rev-parse", ref); got != f.concurrent {
                t.Fatalf("concurrent destination=%s, got %s", f.concurrent, got)
            }
        })
    }
}

func TestModePublicationExpectedRefHookDenial(t *testing.T) {
    for _, message := range []string{"owned policy rejection", "cannot lock ref 'refs/heads/main': permission denied"} {
        t.Run(message, func(t *testing.T) {
            f := newModePublicationRaceFixture(t)
            f.run(t, f.remote, "update-ref", "refs/heads/main", f.base)
            f.hook(t, "echo \""+message+"\" >&2\nexit 1\n")
            err := Push(t.Context(), f.work, PushOptions{
                Remote: f.remote, Branch: f.candidate+":refs/heads/main",
                ExpectedRemoteCommit: &f.base, Env: f.env,
            })
            if !IsErrPushRejected(err) || IsErrPushOutOfDate(err) {
                t.Fatalf("hook denial must remain a rejection, got %v", err)
            }
            if got := f.run(t, f.remote, "rev-parse", "refs/heads/main"); got != f.base {
                t.Fatalf("hook denial changed destination from %s to %s", f.base, got)
            }
        })
    }
}
