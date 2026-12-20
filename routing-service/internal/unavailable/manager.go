// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package unavailable

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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

const retryInterval = 2 * time.Second

// Endpoint is the loopback Clash API of the supervised sing-box and the optional
// secret its validated configuration declares.
type Endpoint struct {
	Address string
	Secret  string
}

// Controller switches one sing-box selector.
type Controller interface {
	Select(endpoint Endpoint, selector, member string) error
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
type Manager struct {
	authority  *Authority
	controller Controller
	now        func() time.Time
	logf       func(string, ...any)
	listen     func(string, lookupFunc, leafFunc) (*Server, error)

	mutex      sync.Mutex
	active     bool
	metadata   serviceconfig.Metadata
	server     *Server
	lease      Lease
	applied    map[string]string
	lastError  string
	retryAfter time.Time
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

// Activate starts the listener for an applied configuration and puts every
// selector where the lease says. It runs after every sing-box start, because the
// cache file restores the selection of the previous run.
func (manager *Manager) Activate(metadata serviceconfig.Metadata) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.server != nil && (metadata.UnavailablePage == "" || manager.server.Address() != metadata.UnavailablePage) {
		_ = manager.server.Close()
		manager.server = nil
	}
	manager.active = true
	manager.metadata = metadata
	manager.applied = map[string]string{}
	manager.lastError = ""
	if metadata.UnavailablePage != "" && manager.server == nil {
		server, err := manager.listen(metadata.UnavailablePage, manager.lookup, manager.authority.Leaf)
		if err != nil {
			manager.lastError = "the unavailable page could not listen: " + err.Error()
			manager.logf("unavailable page: %s", manager.lastError)
		} else {
			manager.server = server
		}
	}
	manager.reconcileLocked()
}

// Deactivate releases the listener when routing stops.
func (manager *Manager) Deactivate() {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.server != nil {
		_ = manager.server.Close()
		manager.server = nil
	}
	manager.active = false
	manager.metadata = serviceconfig.Metadata{}
	manager.applied = map[string]string{}
	manager.current.Store(&snapshot{})
}

// UpdateLease replaces the lease and moves the selectors at once.
func (manager *Manager) UpdateLease(raw []byte) (Status, error) {
	lease, err := ParseLease(raw, manager.now())
	if err != nil {
		return Status{}, err
	}
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	manager.lease = lease
	manager.reconcileLocked()
	return manager.statusLocked(), nil
}

// Tick expires the lease and retries a selector switch that failed.
func (manager *Manager) Tick() {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	now := manager.now()
	if !manager.lease.Expires.IsZero() && !manager.lease.live(now) {
		manager.lease = Lease{}
		manager.reconcileLocked()
		return
	}
	if manager.active && now.After(manager.retryAfter) {
		manager.reconcileLocked()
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
		return nil, err
	}
	manager.mutex.Lock()
	manager.reconcileLocked()
	manager.mutex.Unlock()
	result := map[string]any{"certificate": nil}
	if certificate != nil {
		result["certificate"] = string(certificate)
	}
	return result, nil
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

// reconcileLocked switches every selector whose known position differs from the
// lease. A selector absent from applied has an unknown position and is switched.
func (manager *Manager) reconcileLocked() {
	desired := manager.desiredLocked()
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
	// Park the page first and release it last, so a request that arrives while the
	// selectors move never finds the listener without its connection.
	manager.current.Store(&snapshot{entries: mergeEntries(manager.current.Load().entries, entries)})
	if !manager.active || manager.metadata.Controller == "" {
		manager.current.Store(&snapshot{entries: entries})
		return
	}
	selectors := make([]string, 0, len(desired))
	for selector := range desired {
		selectors = append(selectors, selector)
	}
	sort.Strings(selectors)
	var failures []string
	for _, selector := range selectors {
		member := desired[selector]
		if applied, known := manager.applied[selector]; known && applied == member {
			continue
		}
		if err := manager.controller.Select(Endpoint{Address: manager.metadata.Controller, Secret: manager.metadata.ControllerSecret}, selector, member); err != nil {
			delete(manager.applied, selector)
			failures = append(failures, selector)
			continue
		}
		manager.applied[selector] = member
	}
	manager.current.Store(&snapshot{entries: entries})
	if len(failures) > 0 {
		manager.lastError = "the routing controller did not switch " + strings.Join(failures, ", ")
		manager.retryAfter = manager.now().Add(retryInterval)
		manager.logf("unavailable page: %s", manager.lastError)
	} else if manager.server != nil || manager.metadata.UnavailablePage == "" {
		manager.lastError = ""
	}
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
