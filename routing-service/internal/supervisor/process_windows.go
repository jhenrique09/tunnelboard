// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package supervisor

import (
	"errors"
	"os/exec"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsChild struct {
	command *exec.Cmd
	job     windows.Handle
	done    chan error
	mutex   sync.Mutex
	running bool
}

func startChild(command *exec.Cmd) (Child, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	information := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	information.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&information)), uint32(unsafe.Sizeof(information))); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	if err = command.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(command.Process.Pid))
	if err != nil {
		command.Process.Kill()
		windows.CloseHandle(job)
		return nil, err
	}
	err = windows.AssignProcessToJobObject(job, process)
	windows.CloseHandle(process)
	if err != nil {
		command.Process.Kill()
		windows.CloseHandle(job)
		return nil, err
	}
	child := &windowsChild{command: command, job: job, done: make(chan error, 1), running: true}
	go func() {
		err := command.Wait()
		child.mutex.Lock()
		child.running = false
		child.mutex.Unlock()
		child.done <- err
	}()
	return child, nil
}

func (child *windowsChild) PID() int { return child.command.Process.Pid }
func (child *windowsChild) Running() bool {
	child.mutex.Lock()
	defer child.mutex.Unlock()
	return child.running
}
func (child *windowsChild) Wait() error { return <-child.done }
func (child *windowsChild) Stop(timeout time.Duration) error {
	if !child.Running() {
		windows.CloseHandle(child.job)
		return nil
	}
	if err := windows.TerminateJobObject(child.job, 1); err != nil {
		return err
	}
	windows.CloseHandle(child.job)
	select {
	case <-child.done:
		return nil
	case <-time.After(timeout):
		return errors.New("sing-box job did not stop")
	}
}
