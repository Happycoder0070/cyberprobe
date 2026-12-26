//go:build windows

package updater

import (
	"os"
)

// atomicReplaceFile replaces dst with src on Windows (used for local dev/tests;
// a verified backup copy of dst already exists before this helper is called).
func atomicReplaceFile(src, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		if err := os.Remove(dst); err != nil {
			return err
		}
	}
	return os.Rename(src, dst)
}
