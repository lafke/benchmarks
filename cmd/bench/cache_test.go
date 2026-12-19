package main

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestConcurrentCache(t *testing.T) {
	root := t.TempDir()
	a := &env{cache: root}
	closeA, err := a.startRun()
	if err != nil {
		t.Fatal(err)
	}
	defer closeA()
	live := a.stageDir("same")
	if err := os.MkdirAll(live, 0700); err != nil {
		t.Fatal(err)
	}
	var builds atomic.Int32
	err = parallel(8, 8, func(i int) error {
		b := &env{cache: root}
		done, err := b.startRun()
		if err != nil {
			return err
		}
		defer done()
		if b.stageDir("same") == live {
			t.Error("shared stage")
		}
		dest := filepath.Join(root, "published")
		return b.publish(dest, func(tmp string) error {
			builds.Add(1)
			time.Sleep(20 * time.Millisecond)
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Error("partial publication")
			}
			return os.WriteFile(filepath.Join(tmp, "complete"), nil, 0600)
		})
	})
	if err != nil || builds.Load() != 1 {
		t.Fatalf("builds %d: %v", builds.Load(), err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "published", "complete")); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverAbandonedRun(t *testing.T) {
	e := &env{cache: t.TempDir()}
	stale := filepath.Join(e.cache, "runs", "run-dead", "partial")
	if err := os.MkdirAll(stale, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(stale), ".lease"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	done, err := e.startRun()
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("abandoned build survived")
	}
	dest := filepath.Join(e.cache, "entry")
	if err := e.publish(dest, func(string) error { return os.ErrInvalid }); err == nil {
		t.Fatal("build succeeded")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("failed build published")
	}
}
