// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package unavailable

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
)

type selection struct{ selector, member string }

// fakeController models the Clash API of one sing-box: positions holds where
// each selector really is, which a foreign process may change behind the
// manager's back.
type fakeController struct {
	mutex     sync.Mutex
	calls     []selection
	failing   map[string]bool
	positions map[string]string
	reads     int
	block     chan struct{}
}

func (controller *fakeController) Select(_ Endpoint, selector, member string) error {
	controller.wait()
	controller.mutex.Lock()
	defer controller.mutex.Unlock()
	if controller.failing[selector] {
		return errors.New("controller unavailable")
	}
	controller.calls = append(controller.calls, selection{selector, member})
	if controller.positions == nil {
		controller.positions = map[string]string{}
	}
	controller.positions[selector] = member
	return nil
}

func (controller *fakeController) Positions(Endpoint) (map[string]string, error) {
	controller.wait()
	controller.mutex.Lock()
	defer controller.mutex.Unlock()
	controller.reads++
	positions := map[string]string{}
	for selector, member := range controller.positions {
		positions[selector] = member
	}
	return positions, nil
}

func (controller *fakeController) wait() {
	controller.mutex.Lock()
	block := controller.block
	controller.mutex.Unlock()
	if block != nil {
		<-block
	}
}

// move changes a selector the way a foreign Clash API client would.
func (controller *fakeController) move(selector, member string) {
	controller.mutex.Lock()
	defer controller.mutex.Unlock()
	controller.positions[selector] = member
}

func (controller *fakeController) position(selector string) string {
	controller.mutex.Lock()
	defer controller.mutex.Unlock()
	return controller.positions[selector]
}

func (controller *fakeController) take() []selection {
	controller.mutex.Lock()
	defer controller.mutex.Unlock()
	calls := controller.calls
	controller.calls = nil
	return calls
}

type clock struct {
	mutex sync.Mutex
	value time.Time
}

func (current *clock) now() time.Time {
	current.mutex.Lock()
	defer current.mutex.Unlock()
	return current.value
}

func (current *clock) advance(duration time.Duration) {
	current.mutex.Lock()
	defer current.mutex.Unlock()
	current.value = current.value.Add(duration)
}

func fixtureMetadata(t *testing.T) serviceconfig.Metadata {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-unavailable-page.json"))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := serviceconfig.Validate(raw)
	if err != nil {
		t.Fatal(err)
	}
	metadata.UnavailablePage = "127.0.0.1:0"
	return metadata
}

func newManager(t *testing.T) (*Manager, *fakeController, *clock) {
	t.Helper()
	controller := &fakeController{failing: map[string]bool{}}
	manager := NewManager(filepath.Join(t.TempDir(), "unavailable-page"), controller)
	current := &clock{value: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
	manager.now = current.now
	manager.authority.now = current.now
	manager.logf = func(string, ...any) {}
	t.Cleanup(manager.Deactivate)
	return manager, controller, current
}

func lease(t *testing.T, manager *Manager, document string) Status {
	t.Helper()
	status, err := manager.UpdateLease([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func contains(calls []selection, wanted selection) bool {
	for _, call := range calls {
		if call == wanted {
			return true
		}
	}
	return false
}

// connect performs a SOCKS5 CONNECT and returns the reply code.
func connect(t *testing.T, address, host string, port int) (net.Conn, byte) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(connection, greeting); err != nil || greeting[1] != 0 {
		t.Fatalf("greeting failed: %v %v", greeting, err)
	}
	request := []byte{5, 1, 0}
	if address, err := netip.ParseAddr(host); err == nil && address.Is4() {
		raw := address.As4()
		request = append(append(request, 1), raw[:]...)
	} else {
		request = append(append(request, 3, byte(len(host))), host...)
	}
	request = binary.BigEndian.AppendUint16(request, uint16(port))
	if _, err := connection.Write(request); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(connection, reply); err != nil {
		t.Fatal(err)
	}
	return connection, reply[1]
}

func get(t *testing.T, stream io.ReadWriter, method, host, accept string) *http.Response {
	t.Helper()
	request, _ := http.NewRequest(method, "http://"+host+"/path?q=1", nil)
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	if err := request.Write(stream); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(stream), request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestLeaseAcceptsOnlyTheDocumentedShape(t *testing.T) {
	now := time.Now()
	valid := `{"ttl_seconds":30,"locale":"pt-BR","https":true,"parked":{"vpn-customer-a":"code_required"}}`
	parsed, err := ParseLease([]byte(valid), now)
	if err != nil || parsed.Parked["vpn-customer-a"] != "code_required" || parsed.Locale != "pt-BR" || !parsed.HTTPS || !parsed.Expires.Equal(now.Add(30*time.Second)) {
		t.Fatalf("valid lease rejected: %#v %v", parsed, err)
	}
	for _, document := range []string{
		`{"ttl_seconds":30,"locale":"pt-BR","https":true}`,
		`{"ttl_seconds":4,"locale":"en","https":false,"parked":{}}`,
		`{"ttl_seconds":121,"locale":"en","https":false,"parked":{}}`,
		`{"ttl_seconds":30,"locale":"fr","https":false,"parked":{}}`,
		`{"ttl_seconds":30,"locale":"en","https":false,"parked":{"socks-customer-a":"stopped"}}`,
		`{"ttl_seconds":30,"locale":"en","https":false,"parked":{"vpn-customer-a":"<script>"}}`,
		`{"ttl_seconds":30,"locale":"en","https":false,"parked":{},"extra":1}`,
		`{"ttl_seconds":30,"locale":"en","https":false,"parked":{}} {}`,
	} {
		if _, err := ParseLease([]byte(document), now); err == nil {
			t.Fatalf("invalid lease accepted: %s", document)
		}
	}
}

func TestActivationHoldsEverySelectorOnItsConnection(t *testing.T) {
	manager, controller, _ := newManager(t)
	manager.Activate(fixtureMetadata(t))
	calls := controller.take()
	if len(calls) != 2 || !contains(calls, selection{"vpn-customer-a", "socks-customer-a"}) || !contains(calls, selection{"vpn-customer-b", "socks-customer-b"}) {
		t.Fatalf("activation must reset the cached selection: %#v", calls)
	}
	status := manager.Status()
	if status.State != "listening" || status.Address == "" || len(status.Parked) != 0 {
		t.Fatalf("unexpected status: %#v", status)
	}
	connection, code := connect(t, status.Address, "internal.example.org", 80)
	connection.Close()
	if code != socksRefused {
		t.Fatalf("a destination without a lease must be refused, got %d", code)
	}
}

func TestParkedWebRequestsReceiveThePageAndOtherPortsAreRefused(t *testing.T) {
	manager, controller, _ := newManager(t)
	manager.Activate(fixtureMetadata(t))
	controller.take()
	status := lease(t, manager, `{"ttl_seconds":30,"locale":"pt-BR","https":false,"parked":{"vpn-customer-a":"code_required"}}`)
	if calls := controller.take(); len(calls) != 1 || calls[0] != (selection{"vpn-customer-a", serviceconfig.UnavailablePageOutbound}) {
		t.Fatalf("only the parked selector may move: %#v", calls)
	}
	if len(status.Parked) != 1 || status.Parked[0] != "vpn-customer-a" {
		t.Fatalf("unexpected parked status: %#v", status)
	}
	address := manager.Status().Address

	connection, code := connect(t, address, "internal.example.org", 80)
	if code != socksSucceeded {
		t.Fatalf("parked port 80 must be answered, got %d", code)
	}
	response := get(t, connection, http.MethodGet, "internal.example.org", "text/html,application/xhtml+xml")
	body, _ := io.ReadAll(response.Body)
	connection.Close()
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get(MarkerHeader) != "1" || response.Header.Get("Cache-Control") != "no-store, max-age=0" || response.Header.Get("Strict-Transport-Security") != "" {
		t.Fatalf("unexpected response headers: %d %#v", response.StatusCode, response.Header)
	}
	page := string(body)
	for _, expected := range []string{`lang="pt-BR"`, "Este endereço usa a VPN “customer-a”", "código de uso único", "internal.example.org", "Tentar novamente"} {
		if !strings.Contains(page, expected) {
			t.Fatalf("page misses %q", expected)
		}
	}
	if !strings.Contains(response.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal("the page must carry a restrictive policy")
	}

	for _, test := range []struct {
		host string
		port int
	}{
		{"10.20.4.5", 22},             // a parked network on another port
		{"internal.example.org", 443}, // HTTPS without a trusted authority
		{"portal.example.net", 80},    // a connection that is not parked
		{"10.30.0.1", 80},             // its network
		{"www.example.com", 80},       // nothing routed at all
		{"sp.v2.udp-over-tcp.arpa", 0},
	} {
		connection, code := connect(t, address, test.host, test.port)
		connection.Close()
		if code != socksRefused {
			t.Fatalf("%s:%d must be refused, got %d", test.host, test.port, code)
		}
	}

	connection, code = connect(t, address, "10.20.4.5", 80)
	if code != socksSucceeded {
		t.Fatalf("a parked network must be answered on port 80, got %d", code)
	}
	head := get(t, connection, http.MethodHead, "10.20.4.5", "*/*")
	connection.Close()
	if head.StatusCode != http.StatusServiceUnavailable || head.Header.Get(MarkerHeader) != "1" {
		t.Fatalf("unexpected HEAD response: %#v", head)
	}

	connection, _ = connect(t, address, "web.apps.example.org", 80)
	api := get(t, connection, http.MethodGet, "web.apps.example.org", "application/json")
	var document map[string]string
	decodeError := json.NewDecoder(api.Body).Decode(&document)
	connection.Close()
	if err := decodeError; err != nil || document["error"] != "vpn_not_connected" || document["connection"] != "customer-a" || document["reason"] != "code_required" {
		t.Fatalf("unexpected JSON answer: %#v %v", document, err)
	}
}

func TestHTTPSIsIssuedOnlyForRoutedNames(t *testing.T) {
	manager, _, _ := newManager(t)
	manager.Activate(fixtureMetadata(t))
	result, err := manager.Authority("create")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(result["certificate"].(string))) {
		t.Fatal("the authority certificate is not PEM")
	}
	lease(t, manager, `{"ttl_seconds":30,"locale":"en","https":true,"parked":{"vpn-customer-a":"stopped"}}`)
	address := manager.Status().Address

	handshake := func(host, serverName string, verifyIP bool) (*tls.Conn, error) {
		connection, code := connect(t, address, host, 443)
		if code != socksSucceeded {
			connection.Close()
			return nil, errors.New("refused")
		}
		config := &tls.Config{RootCAs: pool, ServerName: serverName, NextProtos: []string{"h2", "http/1.1"}, Time: manager.now}
		if verifyIP {
			config.ServerName = ""
			config.InsecureSkipVerify = true
			config.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
				leaf, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host, CurrentTime: manager.now()})
				return err
			}
		}
		client := tls.Client(connection, config)
		if err := client.Handshake(); err != nil {
			connection.Close()
			return nil, err
		}
		return client, nil
	}

	client, err := handshake("internal.example.org", "internal.example.org", false)
	if err != nil {
		t.Fatalf("a routed name must verify: %v", err)
	}
	if client.ConnectionState().NegotiatedProtocol != "http/1.1" {
		t.Fatal("the page must not negotiate HTTP/2")
	}
	response := get(t, client, http.MethodGet, "internal.example.org", "text/html")
	client.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unexpected HTTPS status %d", response.StatusCode)
	}
	if client, err := handshake("web.apps.example.org", "web.apps.example.org", false); err != nil {
		t.Fatalf("a routed suffix must verify: %v", err)
	} else {
		client.Close()
	}
	if client, err := handshake("10.20.30.40", "", true); err != nil {
		t.Fatalf("a routed address must verify by IP: %v", err)
	} else {
		client.Close()
	}
	if client, err := handshake("internal.example.org", "bank.example.com", false); err == nil {
		client.Close()
		t.Fatal("a certificate was issued for a name outside the parked connection")
	}
	if client, err := handshake("internal.example.org", "portal.example.net", false); err == nil {
		client.Close()
		t.Fatal("a certificate was issued for another connection's name")
	}

	if _, err := manager.Authority("remove"); err != nil {
		t.Fatal(err)
	}
	if _, err := handshake("internal.example.org", "internal.example.org", false); err == nil {
		t.Fatal("HTTPS must stop once the authority is removed")
	}
}

func TestAnExpiredLeaseReturnsEveryConnection(t *testing.T) {
	manager, controller, current := newManager(t)
	manager.Activate(fixtureMetadata(t))
	lease(t, manager, `{"ttl_seconds":10,"locale":"en","https":false,"parked":{"vpn-customer-a":"stopped","vpn-customer-b":"failed"}}`)
	controller.take()
	current.advance(9 * time.Second)
	manager.Tick()
	if calls := controller.take(); len(calls) != 0 {
		t.Fatalf("a live lease must not move selectors: %#v", calls)
	}
	current.advance(2 * time.Second)
	manager.Tick()
	calls := controller.take()
	if len(calls) != 2 || !contains(calls, selection{"vpn-customer-a", "socks-customer-a"}) || !contains(calls, selection{"vpn-customer-b", "socks-customer-b"}) {
		t.Fatalf("expiry must release every selector: %#v", calls)
	}
	if status := manager.Status(); status.LeaseActive || len(status.Parked) != 0 {
		t.Fatalf("unexpected status after expiry: %#v", status)
	}
}

func TestAFailedSwitchIsRetried(t *testing.T) {
	manager, controller, current := newManager(t)
	manager.Activate(fixtureMetadata(t))
	controller.take()
	controller.failing["vpn-customer-a"] = true
	status := lease(t, manager, `{"ttl_seconds":30,"locale":"en","https":false,"parked":{"vpn-customer-a":"stopped"}}`)
	if status.LastError == "" || len(status.Parked) != 0 {
		t.Fatalf("a failed switch must be reported: %#v", status)
	}
	controller.failing["vpn-customer-a"] = false
	manager.Tick()
	if calls := controller.take(); len(calls) != 0 {
		t.Fatalf("a retry must wait: %#v", calls)
	}
	current.advance(3 * time.Second)
	manager.Tick()
	if calls := controller.take(); len(calls) != 1 || calls[0] != (selection{"vpn-customer-a", serviceconfig.UnavailablePageOutbound}) {
		t.Fatalf("the switch was not retried: %#v", calls)
	}
	if status := manager.Status(); status.LastError != "" || len(status.Parked) != 1 {
		t.Fatalf("unexpected status after retry: %#v", status)
	}
}

func TestNothingIsParkedWithoutAListener(t *testing.T) {
	manager, controller, _ := newManager(t)
	manager.listen = func(string, lookupFunc, leafFunc) (*Server, error) {
		return nil, errors.New("address in use")
	}
	manager.Activate(fixtureMetadata(t))
	lease(t, manager, `{"ttl_seconds":30,"locale":"en","https":false,"parked":{"vpn-customer-a":"stopped"}}`)
	for _, call := range controller.take() {
		if call.member == serviceconfig.UnavailablePageOutbound {
			t.Fatalf("a selector was parked on a listener that does not exist: %#v", call)
		}
	}
	if status := manager.Status(); status.State != "failed" || status.LastError == "" {
		t.Fatalf("unexpected status: %#v", status)
	}
}

func TestTheHTTPControllerSwitchesOneSelector(t *testing.T) {
	var method, path, body string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		raw, _ := io.ReadAll(request.Body)
		method, path, body = request.Method, request.URL.EscapedPath(), string(raw)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	if err := NewHTTPController().Select(Endpoint{Address: address}, "vpn-customer-a", serviceconfig.UnavailablePageOutbound); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPut || path != "/proxies/vpn-customer-a" || body != `{"name":"tunnelboard-unavailable"}` {
		t.Fatalf("unexpected request: %s %s %s", method, path, body)
	}
}

func TestCataloguesShareTheirKeys(t *testing.T) {
	english, portuguese := catalogues["en"], catalogues["pt-BR"]
	if len(english) != len(portuguese) {
		t.Fatal("catalogues differ in size")
	}
	for key := range english {
		if portuguese[key] == "" {
			t.Fatalf("pt-BR misses %s", key)
		}
	}
}

func TestTheAuthorityKeyIsPrivate(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "unavailable-page")
	authority := NewAuthority(directory, nil)
	if _, err := authority.Certificate(true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(directory, authorityKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the key is readable by others: %v", info.Mode())
	}
	reloaded := NewAuthority(directory, nil)
	first, _ := authority.Certificate(false)
	second, err := reloaded.Certificate(false)
	if err != nil || string(first) != string(second) {
		t.Fatal("the authority did not survive a restart")
	}
}

func TestTheProbeIsIssuedOnlyThroughTheServiceChannel(t *testing.T) {
	manager, _, _ := newManager(t)
	if result, err := manager.Authority("probe"); err != nil || result["certificate"] != nil {
		t.Fatalf("a probe without an authority must return nothing: %#v %v", result, err)
	}
	created, err := manager.Authority("create")
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.Authority("probe")
	if err != nil || result["probe_name"] != ProbeName {
		t.Fatalf("unexpected probe: %#v %v", result, err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(created["certificate"].(string)))
	block, _ := pem.Decode([]byte(result["probe"].(string)))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: ProbeName, CurrentTime: manager.now()}); err != nil {
		t.Fatalf("the probe does not verify: %v", err)
	}
	if (serviceconfig.Destinations{}).ContainsDomain(ProbeName) {
		t.Fatal("the probe name must never be routed")
	}
}

func TestTheHTTPControllerSendsTheConfiguredSecret(t *testing.T) {
	var authorization []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		authorization = append(authorization, request.Header.Get("Authorization"))
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	if err := NewHTTPController().Select(Endpoint{Address: address, Secret: "s3cr3t-token"}, "vpn-customer-a", "socks-customer-a"); err != nil {
		t.Fatal(err)
	}
	if err := NewHTTPController().Select(Endpoint{Address: address}, "vpn-customer-a", "socks-customer-a"); err != nil {
		t.Fatal(err)
	}
	if len(authorization) != 2 || authorization[0] != "Bearer s3cr3t-token" || authorization[1] != "" {
		t.Fatalf("unexpected authorization headers: %#v", authorization)
	}
}

func TestAForeignSwitchIsCorrectedFromTheRealPosition(t *testing.T) {
	manager, controller, current := newManager(t)
	manager.Activate(fixtureMetadata(t))
	controller.take()
	// A local process moves a healthy connection to the page listener, or to a
	// listener it owns on the same port.
	controller.move("vpn-customer-a", serviceconfig.UnavailablePageOutbound)
	current.advance(3 * time.Second)
	manager.Tick()
	if got := controller.position("vpn-customer-a"); got != "socks-customer-a" {
		t.Fatalf("the selector was left where a foreign client put it: %s", got)
	}
}

func TestASelectorIsHeldOnItsConnectionWhileThePageCannotListen(t *testing.T) {
	manager, controller, current := newManager(t)
	manager.listen = func(string, lookupFunc, leafFunc) (*Server, error) {
		return nil, errors.New("address in use")
	}
	manager.Activate(fixtureMetadata(t))
	controller.move("vpn-customer-b", serviceconfig.UnavailablePageOutbound)
	current.advance(3 * time.Second)
	manager.Tick()
	if got := controller.position("vpn-customer-b"); got != "socks-customer-b" {
		t.Fatalf("without the listener every selector must be re-asserted on its connection: %s", got)
	}
}

func TestIdleTicksVerifyAtABoundedRate(t *testing.T) {
	manager, controller, current := newManager(t)
	manager.Activate(fixtureMetadata(t))
	controller.take()
	controller.mutex.Lock()
	controller.reads = 0
	controller.mutex.Unlock()
	for range 8 {
		current.advance(250 * time.Millisecond)
		manager.Tick()
	}
	controller.mutex.Lock()
	reads := controller.reads
	controller.mutex.Unlock()
	if reads > 1 || len(controller.take()) != 0 {
		t.Fatalf("two idle seconds made %d reads", reads)
	}
}

func TestDeactivationReturnsParkedSelectors(t *testing.T) {
	manager, controller, _ := newManager(t)
	manager.Activate(fixtureMetadata(t))
	lease(t, manager, `{"ttl_seconds":30,"locale":"en","https":false,"parked":{"vpn-customer-a":"stopped"}}`)
	if got := controller.position("vpn-customer-a"); got != serviceconfig.UnavailablePageOutbound {
		t.Fatalf("the selector was not parked: %s", got)
	}
	manager.Deactivate()
	if got := controller.position("vpn-customer-a"); got != "socks-customer-a" {
		t.Fatalf("a parked selector outlived the listener: %s", got)
	}
}

func TestStatusIsNotBlockedByASlowController(t *testing.T) {
	manager, controller, _ := newManager(t)
	manager.Activate(fixtureMetadata(t))
	block := make(chan struct{})
	controller.mutex.Lock()
	controller.block = block
	controller.mutex.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = manager.UpdateLease([]byte(`{"ttl_seconds":30,"locale":"en","https":false,"parked":{"vpn-customer-a":"stopped"}}`))
	}()
	time.Sleep(50 * time.Millisecond)
	answered := make(chan struct{})
	go func() {
		manager.Status()
		close(answered)
	}()
	select {
	case <-answered:
	case <-time.After(time.Second):
		close(block)
		<-done
		t.Fatal("status waited for the Clash API")
	}
	controller.mutex.Lock()
	controller.block = nil
	controller.mutex.Unlock()
	close(block)
	<-done
}

func TestTheHTTPControllerReadsSelectorPositions(t *testing.T) {
	var authorization, path string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		authorization, path = request.Header.Get("Authorization"), request.URL.Path
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"proxies":{"vpn-customer-a":{"type":"Selector","now":"tunnelboard-unavailable","all":["socks-customer-a","tunnelboard-unavailable"]},"direct":{"type":"Direct"}}}`)
	}))
	defer server.Close()
	positions, err := NewHTTPController().Positions(Endpoint{Address: strings.TrimPrefix(server.URL, "http://"), Secret: "token"})
	if err != nil {
		t.Fatal(err)
	}
	if path != "/proxies" || authorization != "Bearer token" || len(positions) != 1 || positions["vpn-customer-a"] != serviceconfig.UnavailablePageOutbound {
		t.Fatalf("unexpected read: %s %s %#v", path, authorization, positions)
	}
}

func TestAMissingAuthorityIsNotReadOnEveryTick(t *testing.T) {
	manager, _, current := newManager(t)
	manager.Activate(fixtureMetadata(t))
	for range 20 {
		current.advance(250 * time.Millisecond)
		manager.Tick()
		manager.Status()
	}
	manager.authority.mutex.Lock()
	reads := manager.authority.reads
	manager.authority.mutex.Unlock()
	if reads > 1 {
		t.Fatalf("a missing authority was read %d times", reads)
	}
	if _, err := manager.Authority("create"); err != nil {
		t.Fatal(err)
	}
	if !manager.Status().HTTPSAvailable {
		t.Fatal("a created authority must be seen at once")
	}
	if _, err := manager.Authority("remove"); err != nil {
		t.Fatal(err)
	}
	if manager.Status().HTTPSAvailable {
		t.Fatal("a removed authority must be forgotten at once")
	}
}

func TestCloseDoesNotWaitForAnIdleClient(t *testing.T) {
	manager, _, _ := newManager(t)
	manager.Activate(fixtureMetadata(t))
	connection, err := net.DialTimeout("tcp", manager.Status().Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	time.Sleep(50 * time.Millisecond)
	started := time.Now()
	manager.Deactivate()
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("an idle client delayed the stop by %v", elapsed)
	}
}

func TestHTTPSToANameRoutedByNetworkIsAnswered(t *testing.T) {
	manager, _, _ := newManager(t)
	manager.Activate(fixtureMetadata(t))
	result, err := manager.Authority("create")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(result["certificate"].(string)))
	lease(t, manager, `{"ttl_seconds":30,"locale":"en","https":true,"parked":{"vpn-customer-a":"stopped"}}`)
	address := manager.Status().Address
	handshake := func(target, serverName string) error {
		connection, code := connect(t, address, target, 443)
		defer connection.Close()
		if code != socksSucceeded {
			return errors.New("refused")
		}
		client := tls.Client(connection, &tls.Config{RootCAs: pool, ServerName: serverName, Time: manager.now})
		return client.Handshake()
	}
	// A name the connection routes only through its network: the CONNECT names
	// the address inside 10.20.0.0/16 and the browser sends the name as SNI.
	if err := handshake("10.20.4.5", "files.example.com"); err != nil {
		t.Fatalf("a name reached through a parked network must verify: %v", err)
	}
	for _, test := range []struct{ target, serverName string }{
		{"10.30.4.5", "files.example.com"},            // another connection's network
		{"10.20.4.5", ProbeName},                      // the reserved probe name
		{"10.20.4.5", "bad name.example.com"},         // not a host name
		{"internal.example.org", "files.example.com"}, // a routed name asking for another
	} {
		if err := handshake(test.target, test.serverName); err == nil {
			t.Fatalf("a certificate was issued for %s through %s", test.serverName, test.target)
		}
	}
}

func TestAnUnreadRequestBodyDoesNotTruncateThePage(t *testing.T) {
	manager, _, _ := newManager(t)
	manager.Activate(fixtureMetadata(t))
	lease(t, manager, `{"ttl_seconds":30,"locale":"en","https":false,"parked":{"vpn-customer-a":"stopped"}}`)
	for range 5 {
		connection, code := connect(t, manager.Status().Address, "internal.example.org", 80)
		if code != socksSucceeded {
			t.Fatalf("refused: %d", code)
		}
		body := strings.Repeat("x", 32*1024)
		request, _ := http.NewRequest(http.MethodPost, "http://internal.example.org/upload", strings.NewReader(body))
		request.Header.Set("Accept", "text/html")
		go func() { _ = request.Write(connection) }()
		response, err := http.ReadResponse(bufio.NewReader(connection), request)
		if err != nil {
			connection.Close()
			t.Fatal(err)
		}
		page, err := io.ReadAll(response.Body)
		connection.Close()
		if err != nil || int64(len(page)) != response.ContentLength || response.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("the page was truncated: %d of %d, %v", len(page), response.ContentLength, err)
		}
	}
}

func TestAnUnusableAuthorityIsSetAsideAndRecreated(t *testing.T) {
	for name, damage := range map[string]func(directory string) error{
		"key without certificate": func(directory string) error {
			return os.Remove(filepath.Join(directory, authorityCertificateFile))
		},
		"corrupt certificate": func(directory string) error {
			return os.WriteFile(filepath.Join(directory, authorityCertificateFile), []byte("not a certificate"), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "unavailable-page")
			if _, err := NewAuthority(directory, nil).Certificate(true); err != nil {
				t.Fatal(err)
			}
			if err := damage(directory); err != nil {
				t.Fatal(err)
			}
			authority := NewAuthority(directory, nil)
			if authority.Available() {
				t.Fatal("a damaged authority was reported available")
			}
			certificate, err := authority.Certificate(true)
			if err != nil || certificate == nil {
				t.Fatalf("create did not recover a damaged authority: %v", err)
			}
			if reloaded, err := NewAuthority(directory, nil).Certificate(false); err != nil || string(reloaded) != string(certificate) {
				t.Fatalf("the recreated authority did not persist: %v", err)
			}
			if err := authority.Remove(); err != nil {
				t.Fatal(err)
			}
			if certificate, err := NewAuthority(directory, nil).Certificate(false); err != nil || certificate != nil {
				t.Fatalf("remove left an authority behind: %v", err)
			}
		})
	}
}

func TestTheAuthorityDirectoryIsPrivateAfterCreation(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "unavailable-page")
	if err := os.MkdirAll(directory, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAuthority(directory, nil).Certificate(true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("a pre-created authority directory kept its permissions: %v", info.Mode())
	}
}

func TestARepeatedFailureIsLoggedOnce(t *testing.T) {
	manager, controller, current := newManager(t)
	var logged []string
	manager.logf = func(format string, arguments ...any) {
		logged = append(logged, format)
	}
	manager.listen = func(string, lookupFunc, leafFunc) (*Server, error) {
		return nil, errors.New("address in use")
	}
	controller.failing["vpn-customer-a"] = true
	manager.Activate(fixtureMetadata(t))
	first := len(logged)
	for range 10 {
		current.advance(3 * time.Second)
		manager.Tick()
	}
	if first == 0 || len(logged) != first {
		t.Fatalf("a failure that did not change was logged %d times after %d", len(logged)-first, first)
	}
}
