//go:build linux

package h2

import (
	"fmt"
	"net"
	"syscall"
)

const (
	// tcpNotsentLowat matches Linux <linux/tcp.h> TCP_NOTSENT_LOWAT (25).
	tcpNotsentLowat = 25
	// carrierTCPNotsentLowat caps unsent kernel write-queue bytes on Linux
	// carrier sockets to 128 KB to prevent multi-megabyte Send-Q bufferbloat.
	carrierTCPNotsentLowat = 131072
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
		raw, err := tcp.SyscallConn()
		if err == nil {
			_ = raw.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotsentLowat, carrierTCPNotsentLowat) // #nosec G115 -- Linux fd fits int
			})
		}
		return nil
	}
	if sc != nil {
		if raw, err := sc.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)                  // #nosec G115 -- Linux fd fits int
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 0)                  // #nosec G115 -- Linux fd fits int
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotsentLowat, carrierTCPNotsentLowat) // #nosec G115 -- Linux fd fits int
			})
		}
	}
	return nil
}
