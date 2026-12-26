//go:build !windows

package updater

import "os"

// atomicReplaceFile performs a single atomic POSIX rename on the same filesystem.
func atomicReplaceFile(src, dst string) error {
	return os.Rename(src, dst)
}
