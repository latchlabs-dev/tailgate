package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	defaultOperatorSocket      = "/run/tailgate-admin/operator.sock"
	operatorSocketReadTimeout  = 5 * time.Second
	operatorSocketWriteTimeout = 5 * time.Second
	operatorSocketExecTimeout  = 30 * time.Second
	operatorSocketDialTimeout  = 5 * time.Second
	operatorSocketMaxConns     = 16
)

type operatorSocketRequest struct {
	Request operatorRequest `json:"request"`
	Apply   bool            `json:"apply"`
}

type operatorSocketResponse struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

type operatorSocketServer struct {
	app        *app
	path       string
	listener   *net.UnixListener
	authMu     sync.RWMutex
	serviceUID uint32
	peerUID    func(*net.UnixConn) (uint32, error)
	sem        chan struct{}

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func (s *operatorSocketServer) setPeerAuth(serviceUID uint32, peerUID func(*net.UnixConn) (uint32, error)) {
	s.authMu.Lock()
	s.serviceUID = serviceUID
	s.peerUID = peerUID
	s.authMu.Unlock()
}

func operatorPeerAllowed(peerUID, serviceUID uint32) bool {
	return peerUID == 0 || peerUID == serviceUID
}

func trustedOperatorSocketDir(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return false
	}
	perm := info.Mode().Perm()
	if stat.Uid == 0 && perm&0027 == 0 {
		return true
	}
	return stat.Uid == uint32(os.Geteuid()) && perm&0077 == 0
}

func (a *app) startOperatorSocket(ctx context.Context, path string) (*operatorSocketServer, error) {
	if a.workflow == nil || !a.o.accessWrites || a.o.demo {
		return nil, errors.New("operator socket requires the real enabled workflow")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("operator socket requires an absolute clean path")
	}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || !trustedOperatorSocketDir(dirInfo) {
		return nil, errors.New("operator socket directory must be owner-private or root-owned 0750/0700")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("operator socket path exists and is not a socket")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (stat.Uid != uint32(os.Geteuid()) && os.Geteuid() != 0) {
			return nil, errors.New("stale operator socket is not owned by this process")
		}
		if err := os.Remove(path); err != nil {
			return nil, errors.New("unable to remove stale operator socket")
		}
	} else if !os.IsNotExist(err) {
		return nil, errors.New("operator socket path is unavailable")
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return nil, errors.New("operator socket listener is not a Unix domain socket")
	}
	if err := os.Chown(path, os.Geteuid(), os.Getegid()); err != nil {
		_ = ul.Close()
		return nil, errors.New("operator socket ownership failed")
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = ul.Close()
		return nil, errors.New("operator socket permissions failed")
	}
	info, err := os.Lstat(path)
	if err != nil {
		_ = ul.Close()
		return nil, errors.New("operator socket verification failed")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 ||
		stat.Uid != uint32(os.Geteuid()) || stat.Gid != uint32(os.Getegid()) {
		_ = ul.Close()
		return nil, errors.New("operator socket ownership or permissions are unsafe")
	}

	sCtx, cancel := context.WithCancel(ctx)
	s := &operatorSocketServer{
		app:        a,
		path:       path,
		listener:   ul,
		serviceUID: uint32(os.Geteuid()),
		peerUID:    unixPeerUID,
		sem:        make(chan struct{}, operatorSocketMaxConns),
		ctx:        sCtx,
		cancel:     cancel,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *operatorSocketServer) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.cancel()
		closeErr = s.listener.Close()
		if info, err := os.Lstat(s.path); err == nil && info.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(s.path)
		}
		s.wg.Wait()
	})
	return closeErr
}

func (s *operatorSocketServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case s.sem <- struct{}{}:
		case <-s.ctx.Done():
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go func(c *net.UnixConn) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			s.handleConn(c)
		}(conn)
	}
}

func writeOperatorSocketResponse(conn *net.UnixConn, resp operatorSocketResponse) {
	_ = conn.SetWriteDeadline(time.Now().Add(operatorSocketWriteTimeout))
	b, err := json.Marshal(resp)
	if err != nil {
		b = []byte(`{"ok":false,"error":"failed to encode operator response"}`)
	}
	if len(b) > maxResponse {
		b = []byte(`{"ok":false,"error":"operator response exceeds size limit"}`)
	}
	_, _ = conn.Write(append(b, '\n'))
}

func (s *operatorSocketServer) handleConn(conn *net.UnixConn) {
	defer conn.Close()

	s.authMu.RLock()
	peerUIDFn := s.peerUID
	serviceUID := s.serviceUID
	s.authMu.RUnlock()

	uid, err := peerUIDFn(conn)
	if err != nil || !operatorPeerAllowed(uid, serviceUID) {
		log.Printf("operator_socket_rejected uid=%d err=%v", uid, err)
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(operatorSocketReadTimeout))
	b, err := io.ReadAll(io.LimitReader(conn, maxResponse+1))
	if err != nil {
		writeOperatorSocketResponse(conn, operatorSocketResponse{OK: false, Error: "failed to read operator request"})
		return
	}
	if len(b) > maxResponse {
		writeOperatorSocketResponse(conn, operatorSocketResponse{OK: false, Error: "operator request too large"})
		return
	}
	if uniqueJSON(b) != nil {
		writeOperatorSocketResponse(conn, operatorSocketResponse{OK: false, Error: "invalid operator request"})
		return
	}
	var env operatorSocketRequest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&env) != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeOperatorSocketResponse(conn, operatorSocketResponse{OK: false, Error: "invalid operator request"})
		return
	}
	if err := validateOperatorRequest(env.Request); err != nil {
		writeOperatorSocketResponse(conn, operatorSocketResponse{OK: false, Error: err.Error()})
		return
	}

	execCtx, cancel := context.WithTimeout(s.ctx, operatorSocketExecTimeout)
	defer cancel()
	result, err := s.app.executeOperatorRequest(execCtx, env.Request, env.Apply)
	if err != nil {
		writeOperatorSocketResponse(conn, operatorSocketResponse{OK: false, Error: err.Error()})
		return
	}
	rawResult, err := json.Marshal(result)
	if err != nil || len(rawResult) > maxResponse {
		writeOperatorSocketResponse(conn, operatorSocketResponse{OK: false, Error: "operator response exceeds size limit"})
		return
	}
	writeOperatorSocketResponse(conn, operatorSocketResponse{OK: true, Result: rawResult})
}

func operatorSocketExists(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

func sendOperatorSocketRequest(socketPath, requestPath string, apply bool, out io.Writer) error {
	req, err := readOperatorRequestFile(requestPath)
	if err != nil {
		return err
	}
	return sendOperatorSocketEnvelope(socketPath, operatorSocketRequest{Request: req, Apply: apply}, out)
}

func sendOperatorSocketEnvelope(socketPath string, env operatorSocketRequest, out io.Writer) error {
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath {
		return errors.New("operator socket requires an absolute clean path")
	}
	info, err := os.Lstat(socketPath)
	if err != nil {
		return errors.New("operator socket is unavailable")
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("operator socket path is not a Unix domain socket")
	}
	payload, err := json.Marshal(env)
	if err != nil || len(payload) > maxResponse {
		return errors.New("invalid operator request")
	}
	conn, err := net.DialTimeout("unix", socketPath, operatorSocketDialTimeout)
	if err != nil {
		return errors.New("unable to connect to operator socket")
	}
	defer conn.Close()
	uconn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("operator socket connection is not a Unix domain socket")
	}
	_ = uconn.SetDeadline(time.Now().Add(operatorSocketExecTimeout + operatorSocketWriteTimeout))
	if _, err := uconn.Write(append(payload, '\n')); err != nil {
		return errors.New("failed to send operator request")
	}
	if err := uconn.CloseWrite(); err != nil {
		return errors.New("failed to finish operator request")
	}
	b, err := io.ReadAll(io.LimitReader(uconn, maxResponse+1))
	if err != nil {
		return errors.New("failed to read operator socket response")
	}
	if len(b) > maxResponse {
		return errors.New("operator socket response too large")
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return errors.New("operator socket rejected the connection")
	}
	var resp operatorSocketResponse
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&resp) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("invalid operator socket response")
	}
	if !resp.OK {
		if resp.Error == "" {
			return errors.New("operator request failed")
		}
		return errors.New(resp.Error)
	}
	if len(resp.Result) == 0 {
		return errors.New("empty operator socket response")
	}
	_, err = out.Write(append(resp.Result, '\n'))
	return err
}
