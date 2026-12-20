//go:build !windows

package h2

import "os"

func createEscapeLink(linkPath, targetDir string) error {
	return os.Symlink(targetDir, linkPath)
}
