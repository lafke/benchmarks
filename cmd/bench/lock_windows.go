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
	h, err := syscall.CreateFile(p, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err == syscall.Errno(32) {
		return nil, nil
	} // ERROR_SHARING_VIOLATION
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
