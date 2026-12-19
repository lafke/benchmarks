package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCacheOwnership(t *testing.T) {
	for _, kind := range []string{"unknown", "redirect", "lease", "entry", "lock"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			e := &env{cache: root}
			runs := filepath.Join(root, "runs")
			if kind == "redirect" {
				other := t.TempDir()
				if err := os.Symlink(other, runs); err != nil {
					t.Skip(err)
				}
			}
			foreign := filepath.Join(runs, "run-data")
			if err := os.MkdirAll(foreign, 0700); err != nil {
				t.Fatal(err)
			}
			if kind == "lease" {
				if err := os.Symlink(filepath.Join(root, "outside"), filepath.Join(foreign, ".lease")); err != nil {
					t.Skip(err)
				}
			}
			done, err := e.startRun()
			if err == nil {
				defer done()
			} else if kind != "redirect" {
				t.Fatal(err)
			}
			if _, err := os.Stat(foreign); err != nil {
				t.Fatal("unowned data removed")
			}
			if kind == "entry" || kind == "lock" {
				dest := filepath.Join(root, "dest")
				link := dest
				if kind == "lock" {
					link += ".lock"
				}
				if err := os.Symlink(t.TempDir(), link); err != nil {
					t.Skip(err)
				}
				if err := e.publish(dest, func(string) error { return nil }); err == nil {
					t.Fatal("accepted link")
				}
			}
		})
	}
}

func TestProcessLease(t *testing.T) {
	if root := os.Getenv("BENCH_TEST_LEASE_ROOT"); root != "" {
		e := &env{cache: root}
		done, err := e.startRun()
		if err != nil {
			t.Fatal(err)
		}
		defer done()
		err = e.publish(filepath.Join(root, "entry"), func(tmp string) error {
			if err := os.WriteFile(filepath.Join(tmp, "partial"), nil, 0600); err != nil {
				return err
			}
			fmt.Println(tmp)
			time.Sleep(time.Minute)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProcessLease$")
	cmd.Env = append(os.Environ(), "BENCH_TEST_LEASE_ROOT="+root)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	scanner := bufio.NewScanner(out)
	if !scanner.Scan() {
		t.Fatal("child did not start")
	}
	tmp := scanner.Text()
	e := &env{cache: root}
	done, err := e.startRun()
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if _, err := os.Stat(filepath.Join(tmp, "partial")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		// A missing lock file cannot attest that the owner exited.
		lease := filepath.Join(filepath.Dir(tmp), ".lease")
		if err := os.Rename(lease, lease+".saved"); err != nil {
			t.Fatal(err)
		}
		other := &env{cache: root}
		closeOther, err := other.startRun()
		if err != nil {
			t.Fatal(err)
		}
		closeOther()
		if err := os.Rename(lease+".saved", lease); err != nil {
			t.Fatal("lost live build", err)
		}
	}
	cancel()
	if cmd.Wait() == nil {
		t.Fatal("expected cancellation")
	}
	next := &env{cache: root}
	finish, err := next.startRun()
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("abandoned build survived")
	}
	dest := filepath.Join(root, "entry")
	if err := next.publish(dest, func(path string) error { return os.WriteFile(filepath.Join(path, "complete"), nil, 0600) }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "complete")); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupChecksRunIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("open lease forbids renaming")
	}
	e := &env{cache: t.TempDir()}
	done, err := e.startRun()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(e.work, e.work+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.work, 0700); err != nil {
		t.Fatal(err)
	}
	done()
	if _, err := os.Stat(e.work); err != nil {
		t.Fatal("removed replacement directory")
	}
}
