// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin || linux

package platform

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/service"
)

func serveEndpoint(ctx context.Context, owner string, engine *service.Engine) error {
	uid, err := ownerUID(owner)
	if err != nil {
		return err
	}
	layout := DefaultLayout()
	if err := os.MkdirAll(filepath.Dir(layout.Endpoint), 0o700); err != nil {
		return err
	}
	if info, statErr := os.Lstat(layout.Endpoint); statErr == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("routing service endpoint is occupied by an unsafe path")
		}
		if removeErr := os.Remove(layout.Endpoint); removeErr != nil {
			return removeErr
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: layout.Endpoint, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	defer os.Remove(layout.Endpoint)
	if err := os.Chmod(layout.Endpoint, 0o600); err != nil {
		return err
	}
	if err := os.Chown(layout.Endpoint, uid, -1); err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = listener.Close() }()
	semaphore := make(chan struct{}, 16)
	for {
		connection, acceptErr := listener.AcceptUnix()
		if acceptErr != nil {
			if ctx.Err() != nil {
				return nil
			}
			if temporary, ok := acceptErr.(net.Error); ok && temporary.Temporary() {
				continue
			}
			return acceptErr
		}
		semaphore <- struct{}{}
		go func() {
			defer func() { <-semaphore }()
			serveUnixClient(ctx, connection, uid, engine, requestReadTimeout, responseWriteTimeout)
		}()
	}
}

// requestHandler answers one decoded request.
type requestHandler interface {
	Handle(context.Context, protocol.Request) protocol.Response
}

func serveUnixClient(ctx context.Context, connection *net.UnixConn, uid int, handler requestHandler, readTimeout, writeTimeout time.Duration) {
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(readTimeout))
	peer, credentialErr := peerUID(connection)
	if credentialErr != nil || (peer != 0 && peer != uid) {
		_ = connection.SetWriteDeadline(time.Now().Add(writeTimeout))
		_ = protocol.Write(connection, protocol.Failure("unauthorized", "the routing service client is not authorized", "Run TunnelBoard as the user that installed the routing service."))
		return
	}
	request, readErr := protocol.Read(connection)
	if readErr != nil {
		_ = connection.SetWriteDeadline(time.Now().Add(writeTimeout))
		_ = protocol.Write(connection, protocol.Failure("invalid_request", "the routing service request is invalid", "Retry with a compatible TunnelBoard build."))
		return
	}
	response := handler.Handle(ctx, request)
	_ = connection.SetWriteDeadline(time.Now().Add(writeTimeout))
	_ = protocol.Write(connection, response)
}

func requestEndpoint(endpoint string, request protocol.Request) (protocol.Response, error) {
	connection, err := net.DialTimeout("unix", endpoint, 2*time.Second)
	if err != nil {
		return protocol.Response{}, err
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return protocol.Response{}, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return protocol.Response{}, err
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(payload)))
	if _, err := connection.Write(append(length[:], payload...)); err != nil {
		return protocol.Response{}, err
	}
	var responseLength [4]byte
	if _, err := io.ReadFull(connection, responseLength[:]); err != nil {
		return protocol.Response{}, err
	}
	size := binary.BigEndian.Uint32(responseLength[:])
	if size == 0 || size > protocol.MaxMessageBytes {
		return protocol.Response{}, errors.New("routing service returned an invalid response size")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(connection, raw); err != nil {
		return protocol.Response{}, err
	}
	var response protocol.Response
	if err := json.Unmarshal(raw, &response); err != nil {
		return protocol.Response{}, err
	}
	return response, nil
}
