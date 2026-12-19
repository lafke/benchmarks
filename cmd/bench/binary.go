package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Verify the bytes that will actually run. Hard links would still allow
// an in-place update of the installation to change a later invocation.
func snapshotExecutable(dir, src, digest string) (string, error) {
	if digest == "" {
		return "", fmt.Errorf("missing executable digest")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	dst := filepath.Join(dir, filepath.Base(src))
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(f, in)
	closeErr := f.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	if fileDigest(dst) != digest {
		return "", fmt.Errorf("executable digest changed during staging")
	}
	return dst, nil
}

// The stock CLI honors LAFKE_ENGINE ahead of bundled and installed builds.
func pinEngine(path string) (func(), error) {
	old, set := os.LookupEnv("LAFKE_ENGINE")
	if err := os.Setenv("LAFKE_ENGINE", path); err != nil {
		return nil, err
	}
	return func() {
		if set {
			_ = os.Setenv("LAFKE_ENGINE", old)
		} else {
			_ = os.Unsetenv("LAFKE_ENGINE")
		}
	}, nil
}
