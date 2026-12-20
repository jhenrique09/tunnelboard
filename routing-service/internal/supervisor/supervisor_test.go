// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package supervisor

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeChild struct {
	mutex     sync.Mutex
	running   bool
	stopped   bool
	stopError error
}

func (child *fakeChild) PID() int { return 42 }
func (child *fakeChild) Running() bool {
	child.mutex.Lock()
	defer child.mutex.Unlock()
	return child.running
}
func (child *fakeChild) Stop(time.Duration) error {
	child.mutex.Lock()
	if child.stopError != nil {
		child.mutex.Unlock()
		return child.stopError
	}
	child.running = false
	child.stopped = true
	child.mutex.Unlock()
	return nil
}
func (child *fakeChild) Wait() error { return nil }

type fakeRunner struct {
	child           *fakeChild
	valid           bool
	tun             bool
	controller      bool
	staleTun        bool
	staleController bool
}

func (runner *fakeRunner) Check(context.Context, string) error {
	if !runner.valid {
		return errors.New("invalid")
	}
	return nil
}
func (runner *fakeRunner) Start(string, string, string) (Child, error) {
	runner.child.running = true
	return runner.child, nil
}
func (runner *fakeRunner) TUNReady(string, string) bool {
	return runner.staleTun || runner.child.Running() && runner.tun
}
func (runner *fakeRunner) ControllerReady(string) bool {
	return runner.staleController || runner.child.Running() && runner.controller
}

func TestManagerRejectsReadinessFromAnUnownedProcess(t *testing.T) {
	for _, endpoint := range []string{"tun", "controller"} {
		t.Run(endpoint, func(t *testing.T) {
			child := &fakeChild{}
			runner := &fakeRunner{child: child, valid: true, tun: true, controller: true,
				staleTun: endpoint == "tun", staleController: endpoint == "controller"}
			manager := New(runner, "config", "runtime", "log", time.Second)
			if err := manager.Start("", "172.19.0.1", "127.0.0.1:9090"); err == nil {
				t.Fatal("an unowned endpoint was accepted as startup readiness")
			}
			if child.Running() || child.stopped || manager.PID() != 0 {
				t.Fatal("startup interfered with existing resources or launched a competing child")
			}
		})
	}
}

func TestManagerRequiresTunAndControllerReadiness(t *testing.T) {
	child := &fakeChild{}
	runner := &fakeRunner{child: child, valid: true, tun: true, controller: false}
	manager := New(runner, "config", "runtime", "log", 10*time.Millisecond)
	if err := manager.Start("tunnelboard0", "172.19.0.1", "127.0.0.1:9090"); err == nil {
		t.Fatal("missing controller readiness was accepted")
	}
	if !child.stopped || manager.Running() {
		t.Fatal("failed readiness left a child running")
	}
}

func TestManagerStartsAndStopsOwnedChild(t *testing.T) {
	child := &fakeChild{}
	runner := &fakeRunner{child: child, valid: true, tun: true, controller: true}
	manager := New(runner, "config", "runtime", "log", time.Second)
	if err := manager.Start("", "172.19.0.1", "127.0.0.1:9090"); err != nil {
		t.Fatal(err)
	}
	if !manager.Running() || manager.PID() != 42 {
		t.Fatal("child was not tracked")
	}
	if tun, controller := manager.Readiness(); !tun || !controller {
		t.Fatal("live readiness was not reported")
	}
	runner.tun = false
	if tun, controller := manager.Readiness(); tun || !controller {
		t.Fatal("readiness did not reflect the lost TUN interface")
	}
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
	if !child.stopped || manager.Running() {
		t.Fatal("child was not stopped")
	}
}

func TestManagerKeepsOwnershipWhenStopFails(t *testing.T) {
	child := &fakeChild{}
	manager := New(&fakeRunner{child: child, tun: true, controller: true}, "config", "runtime", "log", time.Second)
	if err := manager.Start("", "172.19.0.1", "127.0.0.1:9090"); err != nil {
		t.Fatal(err)
	}
	child.stopError = errors.New("termination failed")
	if err := manager.Stop(); err == nil || !manager.Running() || manager.PID() != child.PID() {
		t.Fatal("a failed stop discarded the owned child")
	}
	child.stopError = nil
	if err := manager.Stop(); err != nil || manager.Running() {
		t.Fatal("stop could not be retried")
	}
}

func TestAReadinessTimeoutKeepsAChildThatDidNotStop(t *testing.T) {
	child := &fakeChild{stopError: errors.New("termination failed")}
	runner := &fakeRunner{child: child, valid: true, tun: true, controller: false}
	manager := New(runner, "config", "runtime", "log", 10*time.Millisecond)
	if err := manager.Start("tunnelboard0", "172.19.0.1", "127.0.0.1:9090"); err == nil {
		t.Fatal("missing controller readiness was accepted")
	}
	if !manager.Running() || manager.PID() != child.PID() {
		t.Fatal("a child that did not stop was forgotten after a readiness timeout")
	}
	child.mutex.Lock()
	child.stopError = nil
	child.mutex.Unlock()
	if err := manager.Stop(); err != nil || manager.Running() {
		t.Fatal("the kept child could not be stopped")
	}
}
