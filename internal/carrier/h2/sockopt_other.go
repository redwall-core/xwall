//go:build !linux && !windows

package h2

import (
	"fmt"
	"net"
	"syscall"
)

func applyCarrierSocketOptions(conn net.Conn) error {
	tcp, sc := unwrapCarrierConn(conn)
	if tcp != nil {
		if err := tcp.SetNoDelay(true); err != nil {
			return fmt.Errorf("set nodelay: %w", err)
		}
		if err := tcp.SetKeepAlive(false); err != nil {
			return fmt.Errorf("disable keepalive: %w", err)
		}
		return nil
	}
	if sc != nil {
		if raw, err := sc.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1) // #nosec G115 -- POSIX fd fits int
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 0) // #nosec G115 -- POSIX fd fits int
			})
		}
	}
	return nil
}
