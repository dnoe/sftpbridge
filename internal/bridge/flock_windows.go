//go:build windows

package bridge

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func lockFileExclusiveNonBlock(f *os.File, lockPath string) error {
	var ol windows.Overlapped
	err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		&ol,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return fmt.Errorf("%w: %s", ErrWatermarkLocked, lockPath)
		}
		return fmt.Errorf("lock watermark %s: %w", lockPath, err)
	}
	return nil
}

func unlockFile(f *os.File) {
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
}
