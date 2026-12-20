// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin

package platform

import (
	"errors"
	"strings"
	"testing"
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
