// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package unavailable

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
)

const (
	// retryInterval spaces retries of a failed switch or listener bind.
	retryInterval = 2 * time.Second
	// verifyInterval spaces reads of the real selector positions.
	verifyInterval = 2 * time.Second
	// reconcileBudget bounds one pass of Clash API calls.
	reconcileBudget = 3 * time.Second
	// releaseBudget bounds returning selectors when routing stops.
	releaseBudget = 2 * time.Second
	// maxProxiesBytes bounds the Clash API proxy list the service reads.
	maxProxiesBytes = 4 * 1024 * 1024
)

// Endpoint is the loopback Clash API of the supervised sing-box and the optional
// secret its validated configuration declares.
type Endpoint struct {
	Address string
	Secret  string
}

// Controller switches sing-box selectors and reads where they really are.
type Controller interface {
	Select(endpoint Endpoint, selector, member string) error
	// Positions returns the member each selector currently uses.
	Positions(endpoint Endpoint) (map[string]string, error)
}

// HTTPController uses the loopback Clash API of the supervised sing-box. It
// never follows proxy settings and never keeps a connection open.
type HTTPController struct{ Client *http.Client }

func NewHTTPController() HTTPController {
	return HTTPController{Client: &http.Client{
		Timeout:   time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

func (controller HTTPController) Select(endpoint Endpoint, selector, member string) error {
	body, err := json.Marshal(map[string]string{"name": member})
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPut, "http://"+endpoint.Address+"/proxies/"+url.PathEscape(selector), bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	authorize(request, endpoint)
	response, err := controller.Client.Do(request)
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusOK {
		return fmt.Errorf("the routing controller answered %d", response.StatusCode)
	}
	return nil
}

func (controller HTTPController) Positions(endpoint Endpoint) (map[string]string, error) {
	request, err := http.NewRequest(http.MethodGet, "http://"+endpoint.Address+"/proxies", nil)
	if err != nil {
		return nil, err
	}
	authorize(request, endpoint)
	response, err := controller.Client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the routing controller answered %d", response.StatusCode)
	}
	var document struct {
		Proxies map[string]struct {
			Now string `json:"now"`
		} `json:"proxies"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxProxiesBytes)).Decode(&document); err != nil {
		return nil, errors.New("the routing controller returned an invalid proxy list")
	}
	positions := make(map[string]string, len(document.Proxies))
	for name, proxy := range document.Proxies {
		if proxy.Now != "" {
			positions[name] = proxy.Now
		}
	}
	return positions, nil
}

// authorize adds the bearer secret the configuration declares. sing-box refuses
// every Clash API call without it once a secret is configured.
func authorize(request *http.Request, endpoint Endpoint) {
	if endpoint.Secret != "" {
		request.Header.Set("Authorization", "Bearer "+endpoint.Secret)
	}
}

// Status is what the application can show about the page.
type Status struct {
	State          string   `json:"state"`
	Address        string   `json:"address,omitempty"`
	Parked         []string `json:"parked"`
	HTTPSAvailable bool     `json:"https_available"`
	LeaseActive    bool     `json:"lease_active"`
	LastError      string   `json:"last_error,omitempty"`
}

type snapshot struct {
	entries map[string]parked
}

// Manager owns the listener, the lease, and the selector positions. Without a
// live lease every selector is held on its connection.
//
// Two locks keep the Clash API out of every status path: mutex guards the state
// and is never held across a network call, and reconciling serializes the passes
// that do call the Clash API, each bounded by reconcileBudget.
type Manager struct {
	authority  *Authority
	controller Controller
	now        func() time.Time
	logf       func(string, ...any)
	listen     func(string, lookupFunc, leafFunc) (*Server, error)

	reconciling sync.Mutex

	mutex      sync.Mutex
	active     bool
	metadata   serviceconfig.Metadata
	generation uint64
	server     *Server
	lease      Lease
	applied    map[string]string
	lastError  string
	nextVerify time.Time
	nextListen time.Time
	logged     map[string]bool
	current    atomic.Pointer[snapshot]
}

func NewManager(authorityDirectory string, controller Controller) *Manager {
	manager := &Manager{
		authority:  NewAuthority(authorityDirectory, nil),
		controller: controller,
		now:        time.Now,
		logf:       log.Printf,
		listen:     Listen,
		applied:    map[string]string{},
	}
	manager.current.Store(&snapshot{})
	return manager
}

// Prepare binds the listener for a configuration before its sing-box starts, so
// the page port is never free while a selector can name it. An unchanged address
// keeps the listener it already has.
func (manager *Manager) Prepare(metadata serviceconfig.Metadata) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	manager.listenLocked(metadata.UnavailablePage)
}

func (manager *Manager) listenLocked(address string) {
	if manager.server != nil && (address == "" || manager.server.Address() != address) {
		_ = manager.server.Close()
		manager.server = nil
	}
	if address == "" || manager.server != nil {
		return
	}
	server, err := manager.listen(address, manager.lookup, manager.authority.Leaf)
	if err != nil {
		message := "the unavailable page could not listen: " + err.Error()
		manager.logOnceLocked(message)
		manager.lastError = message
		manager.nextListen = manager.now().Add(retryInterval)
		return
	}
	manager.server = server
	manager.lastError = ""
}

// Activate starts the listener for an applied configuration and puts every
// selector where the lease says. It runs right after every sing-box start,
// because the cache file restores the selection of the previous run; the real
// positions are read back rather than assumed.
func (manager *Manager) Activate(metadata serviceconfig.Metadata) {
	manager.mutex.Lock()
	manager.generation++
	manager.active = true
	manager.metadata = metadata
	manager.applied = map[string]string{}
	manager.lastError = ""
	manager.listenLocked(metadata.UnavailablePage)
	manager.mutex.Unlock()
	manager.reconcile(true, true)
}

// Suspend returns every selector to its connection and stops answering, but
// keeps the listener bound. Apply uses it before replacing sing-box.
func (manager *Manager) Suspend() { manager.release(false) }

// Deactivate returns every selector to its connection and releases the listener
// when routing stops.
func (manager *Manager) Deactivate() { manager.release(true) }

// release switches every selector that is not known to be on its connection
// back to it, best effort and bounded, before the listener stops answering. When
// sing-box then fails to stop, or restores its cache file on a later start, no
// selector is left pointing at a closed listener.
func (manager *Manager) release(closeListener bool) {
	manager.reconciling.Lock()
	defer manager.reconciling.Unlock()
	manager.mutex.Lock()
	endpoint := manager.endpointLocked()
	pending := map[string]string{}
	if manager.active {
		for selector, member := range manager.metadata.Selectors {
			if manager.applied[selector] != member {
				pending[selector] = member
			}
		}
	}
	manager.generation++
	manager.active = false
	manager.metadata = serviceconfig.Metadata{}
	manager.applied = map[string]string{}
	manager.current.Store(&snapshot{})
	var server *Server
	if closeListener {
		server, manager.server = manager.server, nil
	}
	manager.mutex.Unlock()
	if endpoint.Address != "" && len(pending) > 0 {
		deadline := time.Now().Add(releaseBudget)
		for _, selector := range sortedKeys(pending) {
			if time.Now().After(deadline) {
				break
			}
			_ = manager.controller.Select(endpoint, selector, pending[selector])
		}
	}
	if server != nil {
		_ = server.Close()
	}
}

// Reactivate restores the page after a stop that failed: sing-box is still
// running the previous configuration and its selectors must stay reconciled.
func (manager *Manager) Reactivate(metadata serviceconfig.Metadata) {
	if metadata.Controller == "" {
		return
	}
	manager.Activate(metadata)
}

// UpdateLease replaces the lease and moves the selectors at once.
func (manager *Manager) UpdateLease(raw []byte) (Status, error) {
	lease, err := ParseLease(raw, manager.now())
	if err != nil {
		return Status{}, err
	}
	manager.mutex.Lock()
	manager.lease = lease
	manager.mutex.Unlock()
	manager.reconcile(false, true)
	return manager.Status(), nil
}

// Tick expires the lease, retries a listener that could not bind, and every
// verifyInterval reads the real selector positions and corrects any selector a
// failed switch or another Clash API client left in the wrong place. It never
// waits for a reconciliation already in progress.
func (manager *Manager) Tick() {
	manager.mutex.Lock()
	now := manager.now()
	if !manager.lease.Expires.IsZero() && !manager.lease.live(now) {
		manager.lease = Lease{}
		manager.nextVerify = time.Time{}
	}
	if manager.active && manager.server == nil && manager.metadata.UnavailablePage != "" && !now.Before(manager.nextListen) {
		manager.listenLocked(manager.metadata.UnavailablePage)
		if manager.server != nil {
			manager.nextVerify = time.Time{}
		}
	}
	due := manager.active && !now.Before(manager.nextVerify)
	manager.mutex.Unlock()
	if due {
		manager.reconcile(true, false)
	}
}

func (manager *Manager) Status() Status {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	return manager.statusLocked()
}

// Authority answers the certificate actions: read, create, and remove.
func (manager *Manager) Authority(operation string) (map[string]any, error) {
	var certificate []byte
	var err error
	switch operation {
	case "read":
		certificate, err = manager.authority.Certificate(false)
	case "create":
		certificate, err = manager.authority.Certificate(true)
	case "probe":
		certificate, err = manager.authority.Certificate(false)
		if err == nil && certificate != nil {
			var probe []byte
			if probe, err = manager.authority.Probe(); err == nil {
				return map[string]any{"certificate": string(certificate), "probe": string(probe), "probe_name": ProbeName}, nil
			}
		}
	case "remove":
		err = manager.authority.Remove()
	default:
		return nil, errors.New("unsupported certificate operation")
	}
	if err != nil {
		manager.logf("unavailable page: certificate %s failed: %v", operation, err)
		return nil, err
	}
	manager.mutex.Lock()
	manager.current.Store(&snapshot{entries: manager.entriesLocked(manager.desiredLocked())})
	manager.mutex.Unlock()
	result := map[string]any{"certificate": nil}
	if certificate != nil {
		result["certificate"] = string(certificate)
	}
	return result, nil
}

func (manager *Manager) endpointLocked() Endpoint {
	return Endpoint{Address: manager.metadata.Controller, Secret: manager.metadata.ControllerSecret}
}

func (manager *Manager) desiredLocked() map[string]string {
	desired := map[string]string{}
	live := manager.lease.live(manager.now()) && manager.server != nil
	for selector, member := range manager.metadata.Selectors {
		desired[selector] = member
		if live {
			if _, ok := manager.lease.Parked[selector]; ok {
				desired[selector] = serviceconfig.UnavailablePageOutbound
			}
		}
	}
	return desired
}

func (manager *Manager) entriesLocked(desired map[string]string) map[string]parked {
	entries := map[string]parked{}
	httpsReady := manager.lease.HTTPS && manager.authority.Available()
	for selector, member := range desired {
		if member != serviceconfig.UnavailablePageOutbound {
			continue
		}
		entries[selector] = parked{
			connection:   strings.TrimPrefix(selector, "vpn-"),
			reason:       manager.lease.Parked[selector],
			locale:       manager.lease.Locale,
			https:        httpsReady,
			destinations: manager.metadata.Destinations[selector],
		}
	}
	return entries
}

// reconcile moves every selector whose position differs from the lease. The
// plan is taken under the state lock, the Clash API is called outside it within
// one time budget, and the results are recorded only if the configuration did
// not change meanwhile. With verify set, the real positions are read first, so a
// selector moved by anyone else is corrected; otherwise the recorded positions
// are trusted and only changes are switched.
func (manager *Manager) reconcile(verify, wait bool) {
	if wait {
		manager.reconciling.Lock()
	} else if !manager.reconciling.TryLock() {
		return
	}
	defer manager.reconciling.Unlock()

	manager.mutex.Lock()
	generation := manager.generation
	desired := manager.desiredLocked()
	entries := manager.entriesLocked(desired)
	// Park the page first and release it last, so a request that arrives while the
	// selectors move never finds the listener without its connection.
	manager.current.Store(&snapshot{entries: mergeEntries(manager.current.Load().entries, entries)})
	if !manager.active || manager.metadata.Controller == "" {
		manager.current.Store(&snapshot{entries: entries})
		manager.mutex.Unlock()
		return
	}
	endpoint := manager.endpointLocked()
	known := make(map[string]string, len(manager.applied))
	for selector, member := range manager.applied {
		known[selector] = member
	}
	manager.mutex.Unlock()

	deadline := time.Now().Add(reconcileBudget)
	var failures []string
	verified := false
	if verify {
		positions, err := manager.controller.Positions(endpoint)
		if err != nil {
			failures = append(failures, "the selector positions could not be read: "+err.Error())
		} else {
			verified = true
			known = map[string]string{}
			for selector := range desired {
				if member, ok := positions[selector]; ok {
					known[selector] = member
				}
			}
		}
	}
	results := map[string]string{}
	var unswitched []string
	for _, selector := range sortedKeys(desired) {
		member := desired[selector]
		if current, ok := known[selector]; ok && current == member {
			results[selector] = member
			continue
		}
		if time.Now().After(deadline) {
			unswitched = append(unswitched, selector)
			continue
		}
		if err := manager.controller.Select(endpoint, selector, member); err != nil {
			unswitched = append(unswitched, selector)
			continue
		}
		results[selector] = member
	}
	if len(unswitched) > 0 {
		failures = append(failures, "the routing controller did not switch "+strings.Join(unswitched, ", "))
	}

	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if generation != manager.generation {
		return
	}
	if verified {
		manager.applied = map[string]string{}
	}
	for _, selector := range unswitched {
		delete(manager.applied, selector)
	}
	for selector, member := range results {
		manager.applied[selector] = member
	}
	manager.current.Store(&snapshot{entries: manager.entriesLocked(manager.desiredLocked())})
	now := manager.now()
	if len(failures) > 0 {
		message := strings.Join(failures, "; ")
		// A failure repeats every retry; log it once until it changes.
		manager.logOnceLocked(message)
		manager.lastError = message
		manager.nextVerify = now.Add(retryInterval)
		return
	}
	if verify {
		manager.nextVerify = now.Add(verifyInterval)
	}
	if manager.server != nil || manager.metadata.UnavailablePage == "" {
		manager.lastError = ""
		manager.logged = nil
	}
}

// logOnceLocked logs a failure the first time it occurs; it repeats on every
// retry until a pass succeeds.
func (manager *Manager) logOnceLocked(message string) {
	if manager.logged[message] {
		return
	}
	if manager.logged == nil {
		manager.logged = map[string]bool{}
	}
	if len(manager.logged) < 32 {
		manager.logged[message] = true
	}
	manager.logf("unavailable page: %s", message)
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func mergeEntries(previous, next map[string]parked) map[string]parked {
	merged := make(map[string]parked, len(previous)+len(next))
	for key, value := range previous {
		merged[key] = value
	}
	for key, value := range next {
		merged[key] = value
	}
	return merged
}

func (manager *Manager) lookup(target destination) (parked, bool) {
	entries := manager.current.Load().entries
	for _, entry := range entries {
		if entry.destinations == nil {
			continue
		}
		if target.host != "" && entry.destinations.ContainsDomain(target.host) {
			return entry, true
		}
		if target.host == "" && target.address.IsValid() && entry.destinations.ContainsAddress(target.address) {
			return entry, true
		}
	}
	return parked{}, false
}

func (manager *Manager) statusLocked() Status {
	status := Status{State: "inactive", Parked: []string{}, HTTPSAvailable: manager.authority.Available(), LeaseActive: manager.lease.live(manager.now()), LastError: manager.lastError}
	if manager.active && manager.metadata.UnavailablePage != "" {
		status.State = "failed"
		if manager.server != nil {
			status.State = "listening"
			status.Address = manager.server.Address()
		}
	}
	for selector, member := range manager.applied {
		if member == serviceconfig.UnavailablePageOutbound {
			status.Parked = append(status.Parked, selector)
		}
	}
	sort.Strings(status.Parked)
	return status
}
