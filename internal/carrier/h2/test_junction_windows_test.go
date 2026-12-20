//go:build windows

package h2

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"syscall"
)

// createEscapeLink creates an NTFS directory junction at linkPath pointing to
// targetDir without requiring SeCreateSymbolicLinkPrivilege or external shells.
func createEscapeLink(linkPath, targetDir string) error {
	if err := os.Mkdir(linkPath, 0700); err != nil {
		return err
	}
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	ntTarget := `\??\` + absTarget
	subUTF16, err := syscall.UTF16FromString(ntTarget) // includes trailing NUL
	if err != nil {
		return err
	}
	printUTF16, err := syscall.UTF16FromString(absTarget) // includes trailing NUL
	if err != nil {
		return err
	}
	subByteLen := (len(subUTF16) - 1) * 2
	printByteLen := (len(printUTF16) - 1) * 2

	// REPARSE_DATA_BUFFER for IO_REPARSE_TAG_MOUNT_POINT (0xA0000003).
	const (
		ioReparseTagMountPoint  = 0xA0000003
		fsctlSetReparsePoint    = 0x000900A4
		fileFlagOpenReparse     = 0x00200000
		fileFlagBackupSemantics = 0x02000000
	)
	pathBufLen := len(subUTF16)*2 + len(printUTF16)*2
	reparseDataLen := 8 + pathBufLen
	buf := make([]byte, 8+reparseDataLen)
	binary.LittleEndian.PutUint32(buf[0:4], ioReparseTagMountPoint)
	binary.LittleEndian.PutUint16(buf[4:6], uint16(reparseDataLen))    // #nosec G115 -- path length < 64 KiB
	binary.LittleEndian.PutUint16(buf[6:8], 0)                         // Reserved
	binary.LittleEndian.PutUint16(buf[8:10], 0)                        // SubstituteNameOffset
	binary.LittleEndian.PutUint16(buf[10:12], uint16(subByteLen))      // #nosec G115
	binary.LittleEndian.PutUint16(buf[12:14], uint16(len(subUTF16)*2)) // #nosec G115
	binary.LittleEndian.PutUint16(buf[14:16], uint16(printByteLen))    // #nosec G115

	off := 16
	for _, u := range subUTF16 {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}
	for _, u := range printUTF16 {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}

	linkPtr, err := syscall.UTF16PtrFromString(linkPath)
	if err != nil {
		return err
	}
	h, err := syscall.CreateFile(
		linkPtr,
		syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_EXISTING,
		fileFlagOpenReparse|fileFlagBackupSemantics,
		0,
	)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.CloseHandle(h) }()

	var bytesReturned uint32
	return syscall.DeviceIoControl(
		h,
		fsctlSetReparsePoint,
		&buf[0],
		uint32(len(buf)), // #nosec G115
		nil,
		0,
		&bytesReturned,
		nil,
	)
}
