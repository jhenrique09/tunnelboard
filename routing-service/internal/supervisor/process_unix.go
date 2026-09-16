// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin || linux

package supervisor

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

type unixChild struct {
	command *exec.Cmd
	done    chan error
	mutex   sync.Mutex
	running bool
}

func startChild(command *exec.Cmd) (Child, error) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		return nil, err
	}
	child := &unixChild{command: command, done: make(chan error, 1), running: true}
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
	pid := child.PID()
	if err := syscall.Kill(-pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	select {
	case <-child.done:
		return nil
	case <-time.After(timeout):
		if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
		select {
		case <-child.done:
			return nil
		case <-time.After(2 * time.Second):
			return errors.New("sing-box process group did not stop")
		}
	}
}
