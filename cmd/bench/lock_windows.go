package main

import (
	"os"
	"syscall"
)

func tryLock(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err == syscall.Errno(32) {
		return nil, nil
	} // ERROR_SHARING_VIOLATION
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}

// CreateFile denies sharing, including deletion of a live lease.
func protectDir(string) (func(), error) { return func() {}, nil }
