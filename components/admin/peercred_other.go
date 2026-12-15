//go:build !linux && !darwin

package main

import (
	"errors"
	"net"
)

func unixPeerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("peer credential verification is unsupported on this platform")
}
