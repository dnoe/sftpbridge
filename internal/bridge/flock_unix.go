//go:build unix

package bridge

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func lockFileExclusiveNonBlock(f *os.File, lockPath string) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("%w: %s", ErrWatermarkLocked, lockPath)
		}
		return fmt.Errorf("lock watermark %s: %w", lockPath, err)
	}
	return nil
}

func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
