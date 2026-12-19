package main

import (
	"encoding/json"
	"fmt"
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

// Only collect a directory with an existing regular lease. A missing lease
// can also mean that the name was unlinked while its owner still has it open.
func collectRun(root *os.Root, name string) {
	info, err := root.Lstat(name)
	if err != nil || !info.IsDir() {
		return
	}
	dir := filepath.Join(root.Name(), name)
	path := filepath.Join(dir, ".lease")
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return
	}
	lease, err := tryLock(path)
	if err != nil || lease == nil {
		return
	}
	after, err := lease.Stat()
	if err != nil || !os.SameFile(before, after) {
		lease.Close()
		return
	}
	release, err := protectDir(dir)
	lease.Close()
	if err != nil {
		return
	}
	defer release()
	current, err := root.Lstat(name)
	if err == nil && os.SameFile(info, current) {
		_ = root.RemoveAll(name)
	}
}

// Serialize creation and collection. Never wait for an active owner's lease
// while holding the guard. OS locks are released even on abrupt process exit.
func (e *env) startRun() (func(), error) {
	path := filepath.Join(e.cache, "runs")
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("invalid cache runs directory")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	guard, err := lock(filepath.Join(path, ".guard"))
	if err != nil {
		return nil, err
	}
	defer guard.Close()
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "run-") && entry.IsDir() {
			collectRun(root, entry.Name())
		}
	}
	work, err := os.MkdirTemp(path, "run-")
	if err != nil {
		return nil, err
	}
	owner, err := os.Lstat(work)
	if err != nil {
		return nil, err
	}
	release, err := protectDir(work)
	if err != nil {
		return nil, err
	}
	lease, err := tryLock(filepath.Join(work, ".lease"))
	if err != nil || lease == nil {
		release()
		return nil, fmt.Errorf("cannot acquire private run lease")
	}
	e.work = work
	return func() {
		lease.Close()
		defer release()
		current, err := os.Lstat(work)
		if err != nil || !os.SameFile(owner, current) {
			return
		}
		if err := os.RemoveAll(work); err != nil {
			logf("could not remove private run directory")
		}
	}, nil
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
	if info, err := os.Lstat(dest); !os.IsNotExist(err) {
		if err == nil && !info.IsDir() {
			return fmt.Errorf("cache entry must be a directory without a symlink")
		}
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
