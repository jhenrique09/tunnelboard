// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package unavailable

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	MaxConnections   = 64
	HandshakeTimeout = 5 * time.Second
	RequestTimeout   = 5 * time.Second
	IdleTimeout      = 30 * time.Second
	MaxRequestBytes  = 8 * 1024
	// DrainTimeout and MaxDrainBytes bound how long, and how much, an unread
	// request body is read after the response, so closing does not reset the
	// connection before the client has read the page.
	DrainTimeout  = time.Second
	MaxDrainBytes = 64 * 1024
)

const (
	socksVersion          = 0x05
	socksNoAuthentication = 0x00
	socksNoAcceptable     = 0xff
	socksConnect          = 0x01
	socksAddressIPv4      = 0x01
	socksAddressDomain    = 0x03
	socksAddressIPv6      = 0x04
	socksSucceeded        = 0x00
	socksRefused          = 0x05
	socksCommandRejected  = 0x07
	socksAddressRejected  = 0x08
)

// destination is the SOCKS CONNECT target: a host name or an address, and a port.
type destination struct {
	host    string
	address netip.Addr
	port    int
}

func (target destination) String() string {
	if target.host != "" {
		return target.host
	}
	return target.address.String()
}

// parked is what the manager knows about a destination it currently parks.
type parked struct {
	connection   string
	reason       string
	locale       string
	https        bool
	destinations interface {
		ContainsDomain(string) bool
		ContainsAddress(netip.Addr) bool
	}
}

type lookupFunc func(destination) (parked, bool)
type leafFunc func(name string, address netip.Addr) (*tls.Certificate, error)

// Server is the loopback SOCKS5 endpoint the selectors park on. It answers web
// ports for parked destinations and refuses everything else, which reaches the
// application as the same reset a stopped connection produced before.
type Server struct {
	listener net.Listener
	lookup   lookupFunc
	leaf     leafFunc
	slots    chan struct{}
	group    sync.WaitGroup

	mutex       sync.Mutex
	closed      bool
	connections map[net.Conn]struct{}
}

func Listen(address string, lookup lookupFunc, leaf leafFunc) (*Server, error) {
	host, _, err := net.SplitHostPort(address)
	parsed, parseErr := netip.ParseAddr(host)
	if err != nil || parseErr != nil || !parsed.IsLoopback() {
		return nil, errors.New("the unavailable page must listen on loopback")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	server := &Server{listener: listener, lookup: lookup, leaf: leaf, slots: make(chan struct{}, MaxConnections), connections: map[net.Conn]struct{}{}}
	server.group.Add(1)
	go server.serve()
	return server, nil
}

func (server *Server) Address() string { return server.listener.Addr().String() }

// Close stops accepting, closes every live connection, and waits for their
// handlers, so an idle client never holds up a routing stop.
func (server *Server) Close() error {
	err := server.listener.Close()
	server.mutex.Lock()
	server.closed = true
	for connection := range server.connections {
		_ = connection.Close()
	}
	server.mutex.Unlock()
	server.group.Wait()
	return err
}

func (server *Server) track(connection net.Conn) bool {
	server.mutex.Lock()
	defer server.mutex.Unlock()
	if server.closed {
		return false
	}
	server.connections[connection] = struct{}{}
	return true
}

func (server *Server) forget(connection net.Conn) {
	server.mutex.Lock()
	defer server.mutex.Unlock()
	delete(server.connections, connection)
}

func (server *Server) serve() {
	defer server.group.Done()
	for {
		connection, err := server.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case server.slots <- struct{}{}:
		default:
			connection.Close()
			continue
		}
		if !server.track(connection) {
			<-server.slots
			connection.Close()
			continue
		}
		server.group.Add(1)
		go func() {
			defer server.group.Done()
			defer func() { <-server.slots }()
			defer server.forget(connection)
			defer connection.Close()
			server.handle(connection)
		}()
	}
}

func (server *Server) handle(connection net.Conn) {
	_ = connection.SetDeadline(time.Now().Add(HandshakeTimeout))
	target, ok := readConnect(connection)
	if !ok {
		return
	}
	entry, known := server.lookup(target)
	web := target.port == 80 || (target.port == 443 && entry.https)
	if !known || !web {
		_ = reply(connection, socksRefused)
		return
	}
	if reply(connection, socksSucceeded) != nil {
		return
	}
	var stream net.Conn = connection
	if target.port == 443 {
		stream = tls.Server(connection, server.tlsConfig(target, entry))
		_ = connection.SetDeadline(time.Now().Add(HandshakeTimeout))
		if err := stream.(*tls.Conn).Handshake(); err != nil {
			return
		}
	}
	_ = connection.SetDeadline(time.Now().Add(RequestTimeout))
	reader := bufio.NewReaderSize(io.LimitReader(stream, MaxRequestBytes), 4096)
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	requested := target.String()
	if host := requestHost(request.Host); host != "" && (host == target.host || entry.destinations.ContainsDomain(host)) {
		requested = host
	}
	_ = connection.SetDeadline(time.Now().Add(RequestTimeout))
	if writeResponse(stream, request, pageRequest{
		connection: entry.connection, reason: entry.reason, locale: entry.locale, requested: requested,
	}) != nil {
		return
	}
	finish(connection, stream)
}

// finish half-closes the stream and drains a bounded amount of whatever the
// client still sends, such as an unread request body, before the connection
// closes; closing with unread data would reset it and could truncate the page.
func finish(connection net.Conn, stream net.Conn) {
	if tlsStream, ok := stream.(*tls.Conn); ok {
		_ = tlsStream.CloseWrite()
	}
	if closer, ok := connection.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
	}
	_ = connection.SetDeadline(time.Now().Add(DrainTimeout))
	_, _ = io.Copy(io.Discard, io.LimitReader(connection, MaxDrainBytes))
}

// tlsConfig issues a certificate only for a name or an address routed through
// the parked connection. When the CONNECT names an address inside the parked
// connection's routes, a name reached only through that network may present
// itself as SNI and receives a leaf for that name (decision D1). Any other name
// fails the handshake.
func (server *Server) tlsConfig(target destination, entry parked) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
			routedAddress := target.host == "" && target.address.IsValid() && entry.destinations.ContainsAddress(target.address)
			switch {
			case name != "" && entry.destinations.ContainsDomain(name):
				return server.leaf(name, netip.Addr{})
			case name != "" && routedAddress && issuableName(name):
				return server.leaf(name, netip.Addr{})
			case name != "":
				return nil, errors.New("the requested name is not routed through this connection")
			case target.host != "" && entry.destinations.ContainsDomain(target.host):
				return server.leaf(target.host, netip.Addr{})
			case routedAddress:
				return server.leaf("", target.address)
			default:
				return nil, errors.New("the destination is not routed through this connection")
			}
		},
	}
}

// issuableName accepts a lowercase DNS host name that is not an address and not
// under the reserved .invalid domain, which holds the trust probe name.
func issuableName(name string) bool {
	if name == "" || len(name) > 253 || strings.HasSuffix(name, ".invalid") || name == "invalid" {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for index := 0; index < len(label); index++ {
			character := label[index]
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func requestHost(raw string) string {
	host := raw
	if parsedHost, _, err := net.SplitHostPort(raw); err == nil {
		host = parsedHost
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if len(host) > 253 {
		return ""
	}
	return host
}

// readConnect performs the SOCKS5 greeting and reads one CONNECT request. It
// accepts only the no-authentication method, as sing-box uses it, and answers
// every malformed or unsupported request before closing.
func readConnect(connection net.Conn) (destination, bool) {
	var header [2]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil || header[0] != socksVersion || header[1] == 0 {
		return destination{}, false
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(connection, methods); err != nil {
		return destination{}, false
	}
	accepted := false
	for _, method := range methods {
		if method == socksNoAuthentication {
			accepted = true
		}
	}
	if !accepted {
		_, _ = connection.Write([]byte{socksVersion, socksNoAcceptable})
		return destination{}, false
	}
	if _, err := connection.Write([]byte{socksVersion, socksNoAuthentication}); err != nil {
		return destination{}, false
	}
	var request [4]byte
	if _, err := io.ReadFull(connection, request[:]); err != nil || request[0] != socksVersion {
		return destination{}, false
	}
	if request[1] != socksConnect {
		_ = reply(connection, socksCommandRejected)
		return destination{}, false
	}
	var target destination
	switch request[3] {
	case socksAddressIPv4, socksAddressIPv6:
		size := 4
		if request[3] == socksAddressIPv6 {
			size = 16
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(connection, raw); err != nil {
			return destination{}, false
		}
		address, _ := netip.AddrFromSlice(raw)
		target.address = address.Unmap()
	case socksAddressDomain:
		var length [1]byte
		if _, err := io.ReadFull(connection, length[:]); err != nil || length[0] == 0 {
			return destination{}, false
		}
		raw := make([]byte, length[0])
		if _, err := io.ReadFull(connection, raw); err != nil {
			return destination{}, false
		}
		host := strings.ToLower(strings.TrimSuffix(string(raw), "."))
		if address, err := netip.ParseAddr(host); err == nil {
			target.address = address.Unmap()
		} else {
			target.host = host
		}
	default:
		_ = reply(connection, socksAddressRejected)
		return destination{}, false
	}
	var port [2]byte
	if _, err := io.ReadFull(connection, port[:]); err != nil {
		return destination{}, false
	}
	target.port = int(binary.BigEndian.Uint16(port[:]))
	return target, true
}

func reply(connection net.Conn, code byte) error {
	_, err := connection.Write([]byte{socksVersion, code, 0x00, socksAddressIPv4, 127, 0, 0, 1, 0, 0})
	return err
}
