// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin || linux

package supervisor

import (
	"errors"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
)

type unixChild struct {
	command      *exec.Cmd
	done         chan error
	mutex        sync.Mutex
	running      bool
	signalTarget int
}

func startChild(command *exec.Cmd) (Child, error) {
	// launchd cleans up its job's process group after even an abrupt daemon
	// exit. Darwin children must stay in that group. Linux uses the systemd
	// cgroup for crash cleanup and a child group for ordinary Stop calls.
	if runtime.GOOS == "linux" {
		command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	child := &unixChild{command: command, done: make(chan error, 1), running: true}
	child.signalTarget = command.Process.Pid
	if runtime.GOOS == "linux" {
		child.signalTarget = -child.signalTarget
	}
	go func() {
		err := command.Wait()
		child.mutex.Lock()
		child.running = false
		child.mutex.Unlock()
		child.done <- err
	}()
	return child, nil
}

func (child *unixChild) PID() int { return child.command.Process.Pid }
func (child *unixChild) Running() bool {
	child.mutex.Lock()
	defer child.mutex.Unlock()
	return child.running
}
func (child *unixChild) Wait() error { return <-child.done }

func (child *unixChild) Stop(timeout time.Duration) error {
	if !child.Running() {
		return nil
	}
	if err := syscall.Kill(child.signalTarget, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	select {
	case <-child.done:
		return nil
	case <-time.After(timeout):
		if err := syscall.Kill(child.signalTarget, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
		select {
		case <-child.done:
			return nil
		case <-time.After(2 * time.Second):
			return errors.New("supervised sing-box did not stop")
		}
	}
}
