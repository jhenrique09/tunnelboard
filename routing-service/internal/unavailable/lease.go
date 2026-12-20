// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

// Package unavailable serves the local page that explains a routed destination
// whose connection is not healthy. The desktop application holds a short lease
// naming the parked connections; without a live lease every selector routes to its
// connection and the listener refuses everything, exactly as before the page.
package unavailable

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

const (
	MinLeaseTTL     = 5 * time.Second
	MaxLeaseTTL     = 120 * time.Second
	MaxParkedLeases = 512
)

// Reasons is the closed set a lease may name. No free text crosses the service
// boundary, so nothing an application pushes can be injected into the page.
var Reasons = map[string]bool{
	"stopped":                           true,
	"starting":                          true,
	"reconnecting":                      true,
	"sign_in_required":                  true,
	"credentials_required":              true,
	"code_required":                     true,
	"browser_sign_in_required":          true,
	"device_authorization_required":     true,
	"certificate_confirmation_required": true,
	"update_required":                   true,
	"runtime_unavailable":               true,
	"failed":                            true,
}

var Locales = map[string]bool{"en": true, "pt-BR": true}

var selectorTag = regexp.MustCompile(`^vpn-[a-z][a-z0-9-]{0,62}$`)

var ErrInvalidLease = errors.New("the unavailable-page lease is invalid")

// Lease is one validated application report.
type Lease struct {
	Parked  map[string]string
	Locale  string
	HTTPS   bool
	Expires time.Time
}

type leaseDocument struct {
	TTLSeconds *int               `json:"ttl_seconds"`
	Locale     *string            `json:"locale"`
	HTTPS      *bool              `json:"https"`
	Parked     *map[string]string `json:"parked"`
}

// ParseLease accepts exactly the documented shape and rejects everything else.
func ParseLease(raw []byte, now time.Time) (Lease, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document leaseDocument
	if err := decoder.Decode(&document); err != nil || decoder.More() {
		return Lease{}, ErrInvalidLease
	}
	if document.TTLSeconds == nil || document.Locale == nil || document.HTTPS == nil || document.Parked == nil {
		return Lease{}, ErrInvalidLease
	}
	ttl := time.Duration(*document.TTLSeconds) * time.Second
	if ttl < MinLeaseTTL || ttl > MaxLeaseTTL || !Locales[*document.Locale] {
		return Lease{}, ErrInvalidLease
	}
	parked := *document.Parked
	if len(parked) > MaxParkedLeases {
		return Lease{}, ErrInvalidLease
	}
	copied := make(map[string]string, len(parked))
	for tag, reason := range parked {
		if !selectorTag.MatchString(tag) || !Reasons[reason] {
			return Lease{}, ErrInvalidLease
		}
		copied[tag] = reason
	}
	return Lease{Parked: copied, Locale: *document.Locale, HTTPS: *document.HTTPS, Expires: now.Add(ttl)}, nil
}

func (lease Lease) live(now time.Time) bool {
	return !lease.Expires.IsZero() && now.Before(lease.Expires)
}
