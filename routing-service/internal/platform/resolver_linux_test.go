// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package platform

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestClearingTheLinuxResolverFlushesAnswersCachedForOtherLinks(t *testing.T) {
	var commands []string
	resolver := &linuxResolver{active: true, run: func(executable string, arguments ...string) error {
		commands = append(commands, strings.Join(append([]string{executable}, arguments...), " "))
		return nil
	}}
	if err := resolver.Clear(); err != nil {
		t.Fatal(err)
	}
	expected := []string{resolvectlPath + " revert tunnelboard0", resolvectlPath + " flush-caches"}
	if !slices.Equal(commands, expected) {
		t.Fatalf("unexpected resolver cleanup: %q", commands)
	}
	if resolver.active {
		t.Fatal("the resolver is still active after it was cleared")
	}
}

func TestAFailedLinuxCacheFlushDoesNotFailTheCleanup(t *testing.T) {
	resolver := &linuxResolver{active: true, run: func(_ string, arguments ...string) error {
		if arguments[0] == "flush-caches" {
			return errors.New("systemd-resolved is not running")
		}
		return nil
	}}
	if err := resolver.Clear(); err != nil {
		t.Fatalf("a failed cache flush blocked the cleanup: %v", err)
	}
}
