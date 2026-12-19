package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func lock(path string) (*os.File, error) {
	for {
		f, err := tryLock(path)
		if f != nil || err != nil {
			return f, err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// Serialize lease creation and collection. The OS closes a lease on process death.
func (e *env) startRun() (func(), error) {
	root := filepath.Join(e.cache, "runs")
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	guard, err := lock(filepath.Join(root, ".guard"))
	if err != nil {
		return nil, err
	}
	defer guard.Close()
	paths, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	for _, entry := range paths {
		if !strings.HasPrefix(entry.Name(), "run-") {
			continue
		}
		path := filepath.Join(root, entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() {
			continue
		}
		if f, _ := tryLock(filepath.Join(path, ".lease")); f != nil {
			f.Close()
			os.RemoveAll(path)
		}
	}
	e.work, err = os.MkdirTemp(root, "run-")
	if err != nil {
		return nil, err
	}
	lease, err := lock(filepath.Join(e.work, ".lease"))
	if err != nil {
		return nil, err
	}
	return func() { lease.Close(); os.RemoveAll(e.work) }, nil
}
func (e *env) stageRoot() string {
	if e.work != "" {
		return e.work
	}
	return e.cache
}
func cacheKey(v any) string { b, _ := json.Marshal(v); return sum(b) }
func (e *env) repoDir(c *corpus) string {
	return filepath.Join(e.cache, "git-"+cacheKey([]any{c.Repo, c.Rev, c.Sparse}))
}

// Build on the same filesystem. Never mutate an entry visible to readers.
func (e *env) publish(dest string, build func(string) error) error {
	f, err := lock(dest + ".lock")
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.MkdirTemp(e.stageRoot(), "build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := build(tmp); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}
