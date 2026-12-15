//go:build darwin

package main

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

const (
	darwinSolLocal       = 0
	darwinLocalPeerCred  = 0x001
	darwinXucredVersion  = 0
	darwinXucredMaxGroup = 16
)

// Matches Darwin struct xucred from <sys/ucred.h>.
type darwinXucred struct {
	Version uint32
	UID     uint32
	Ngroups int16
	_       [2]byte
	Groups  [darwinXucredMaxGroup]uint32
}

func unixPeerUID(conn *net.UnixConn) (uint32, error) {
	if conn == nil {
		return 0, errors.New("missing unix connection")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		cred    darwinXucred
		credLen = uint32(unsafe.Sizeof(cred))
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			darwinSolLocal,
			darwinLocalPeerCred,
			uintptr(unsafe.Pointer(&cred)),
			uintptr(unsafe.Pointer(&credLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	}); err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, sockErr
	}
	minLen := uint32(unsafe.Offsetof(cred.UID) + unsafe.Sizeof(cred.UID))
	if credLen < minLen || cred.Version != darwinXucredVersion {
		return 0, errors.New("invalid peer credentials")
	}
	return cred.UID, nil
}
