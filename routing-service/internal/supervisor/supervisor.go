// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

type Child interface {
	PID() int
	Running() bool
	Stop(time.Duration) error
	Wait() error
}

type Runner interface {
	Check(context.Context, string) error
	Start(string, string, string) (Child, error)
	TUNReady(string, string) bool
	ControllerReady(string) bool
}

type OSRunner struct {
	Binary string
}

func (runner OSRunner) Check(ctx context.Context, configPath string) error {
	command := exec.CommandContext(ctx, runner.Binary, "check", "-c", configPath)
	command.Stdin = nil
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sing-box validation failed: %s", safeLastLine(output))
	}
	return nil
}

func (runner OSRunner) Start(configPath, runtimeDirectory, logPath string) (Child, error) {
	if err := os.MkdirAll(runtimeDirectory, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o750); err != nil {
		return nil, err
	}
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	command := exec.Command(runner.Binary, "run", "--config", configPath, "--directory", runtimeDirectory)
	command.Stdin = nil
	command.Stdout = log
	command.Stderr = log
	child, err := startChild(command)
	log.Close()
	return child, err
}

func (OSRunner) TUNReady(interfaceName, address string) bool {
	if interfaceName != "" {
		item, err := net.InterfaceByName(interfaceName)
		return err == nil && item.Flags&net.FlagUp != 0
	}
	wanted := net.ParseIP(address)
	if wanted == nil {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, item := range interfaces {
		if item.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, _ := item.Addrs()
		for _, current := range addresses {
			host, _, splitErr := net.ParseCIDR(current.String())
			if splitErr == nil && host.Equal(wanted) {
				return true
			}
		}
	}
	return false
}

func (OSRunner) ControllerReady(address string) bool {
	connection, err := net.DialTimeout("tcp", address, 250*time.Millisecond)
	if err != nil {
		return false
	}
	connection.Close()
	return true
}

type Manager struct {
	runner  Runner
	config  string
	runtime string
	log     string
	timeout time.Duration

	mutex         sync.Mutex
	child         Child
	interfaceName string
	tunAddress    string
	controller    string
}

func New(runner Runner, configPath, runtimeDirectory, logPath string, timeout time.Duration) *Manager {
	return &Manager{runner: runner, config: configPath, runtime: runtimeDirectory, log: logPath, timeout: timeout}
}

func (manager *Manager) Validate(ctx context.Context, configPath string) error {
	return manager.runner.Check(ctx, configPath)
}

func (manager *Manager) Start(interfaceName, tunAddress, controller string) error {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.child != nil && manager.child.Running() {
		return nil
	}
	// Existing endpoints cannot prove readiness of the child we are about to
	// launch. Refuse to compete with an orphan or another routing owner.
	if manager.runner.TUNReady(interfaceName, tunAddress) || manager.runner.ControllerReady(controller) {
		return errors.New("routing resources are already active without a supervised sing-box child; stop the previous routing process before retrying")
	}
	child, err := manager.runner.Start(manager.config, manager.runtime, manager.log)
	if err != nil {
		return fmt.Errorf("start sing-box: %w", err)
	}
	manager.child = child
	manager.interfaceName = interfaceName
	manager.tunAddress = tunAddress
	manager.controller = controller
	deadline := time.Now().Add(manager.timeout)
	for time.Now().Before(deadline) {
		if !child.Running() {
			manager.child = nil
			return errors.New("sing-box exited during startup")
		}
		if manager.runner.TUNReady(interfaceName, tunAddress) && manager.runner.ControllerReady(controller) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := child.Stop(2 * time.Second); err != nil {
		// Keep ownership: a child that did not stop must not be replaced by a
		// competing one, and a later Stop retries it.
		return fmt.Errorf("sing-box readiness timed out and the child did not stop: %w", err)
	}
	manager.child = nil
	return errors.New("sing-box readiness timed out")
}

func (manager *Manager) Stop() error {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.child == nil {
		return nil
	}
	err := manager.child.Stop(5 * time.Second)
	if err != nil {
		// Keep ownership until termination is confirmed. Losing this reference
		// would let a subsequent Start compete with a still-running child.
		return err
	}
	manager.child = nil
	manager.interfaceName = ""
	manager.tunAddress = ""
	manager.controller = ""
	return err
}

func (manager *Manager) Running() bool {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	return manager.child != nil && manager.child.Running()
}

func (manager *Manager) PID() int {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.child == nil || !manager.child.Running() {
		return 0
	}
	return manager.child.PID()
}

func (manager *Manager) Readiness() (bool, bool) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.child == nil || !manager.child.Running() {
		return false, false
	}
	return manager.runner.TUNReady(
		manager.interfaceName,
		manager.tunAddress,
	), manager.runner.ControllerReady(manager.controller)
}

func safeLastLine(output []byte) string {
	const maximum = 512
	if len(output) > maximum {
		output = output[len(output)-maximum:]
	}
	for index, value := range output {
		if value < 0x20 && value != '\n' && value != '\t' {
			output[index] = ' '
		}
	}
	return string(output)
}
