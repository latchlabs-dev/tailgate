//go:build linux

package main

import (
	"errors"
	"net"
	"syscall"
)

func unixPeerUID(conn *net.UnixConn) (uint32, error) {
	if conn == nil {
		return 0, errors.New("missing unix connection")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		ucred   *syscall.Ucred
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, sockErr
	}
	if ucred == nil {
		return 0, errors.New("peer credentials unavailable")
	}
	return ucred.Uid, nil
}
