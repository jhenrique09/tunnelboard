// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin

package platform

import (
	"errors"
	"strings"
	"testing"

	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
)

func TestRepairContinuesWhenTheJobIsNotLoaded(t *testing.T) {
	for _, test := range []struct {
		name      string
		bootout   error
		print     error
		wantError bool
	}{
		{"loaded job unloads", nil, nil, false},
		{"job not loaded", errors.New("Boot-out failed: 3: No such process"), errors.New("Could not find service"), false},
		{"loaded job refuses to unload", errors.New("Boot-out failed: 5: Input/output error"), nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls []string
			err := bootoutDarwinService(func(_ string, arguments ...string) error {
				calls = append(calls, strings.Join(arguments, " "))
				if arguments[0] == "bootout" {
					return test.bootout
				}
				return test.print
			})
			if (err != nil) != test.wantError {
				t.Fatalf("unexpected result %v after %v", err, calls)
			}
			if calls[0] != "bootout system/app.tunnelboard.routing-service" {
				t.Fatalf("unexpected calls: %v", calls)
			}
		})
	}
}

func TestOneApplyFlushesTheDNSCacheOnce(t *testing.T) {
	flushes := 0
	resolver := &darwinResolver{directory: t.TempDir(), flush: func() { flushes++ }}
	if err := resolver.Clear(); err != nil || flushes != 0 {
		t.Fatalf("clearing nothing flushed the cache %d times: %v", flushes, err)
	}
	metadata := serviceconfig.Metadata{ResolverDomains: []string{"internal.example.org", "example.net"}, ResolverAddress: "172.19.0.2"}
	if err := resolver.Apply(metadata); err != nil {
		t.Fatal(err)
	}
	if flushes != 1 || !resolver.Ready(metadata) {
		t.Fatalf("one apply flushed %d times", flushes)
	}
	if err := resolver.Apply(serviceconfig.Metadata{}); err != nil || flushes != 2 {
		t.Fatalf("replacing the files flushed %d times in total: %v", flushes, err)
	}
	if err := resolver.Apply(serviceconfig.Metadata{}); err != nil || flushes != 2 {
		t.Fatalf("an apply that changed nothing flushed: %d %v", flushes, err)
	}
}
