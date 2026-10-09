// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package supervisor

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsChild struct {
	pid      uint32
	job      windows.Handle
	done     chan error
	mutex    sync.Mutex
	running  bool
	closeJob sync.Once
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
	process, err := createProcessInJob(command, job)
	if err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	windows.CloseHandle(process.Thread)
	child := &windowsChild{pid: process.ProcessId, job: job, done: make(chan error, 1), running: true}
	go func() {
		_, err := windows.WaitForSingleObject(process.Process, windows.INFINITE)
		var exitCode uint32
		if err == nil {
			err = windows.GetExitCodeProcess(process.Process, &exitCode)
		}
		windows.CloseHandle(process.Process)
		if err == nil && exitCode != 0 {
			err = fmt.Errorf("sing-box exited with code %d", exitCode)
		}
		child.mutex.Lock()
		child.running = false
		child.closeJob.Do(func() { windows.CloseHandle(child.job) })
		child.mutex.Unlock()
		child.done <- err
	}()
	return child, nil
}

// The job association is part of CreateProcess itself. Starting first and then
// assigning (even with a suspended thread) can orphan a process if the supervisor
// dies in between. Only the log handles are inherited; the job handle stays owned
// by the supervisor so its death closes the last handle and terminates the child.
func createProcessInJob(command *exec.Cmd, job windows.Handle) (windows.ProcessInformation, error) {
	var result windows.ProcessInformation
	if command.Stdin != nil || command.Env != nil || command.SysProcAttr != nil {
		return result, errors.New("routing children require null stdin and the service environment")
	}
	application, err := windows.UTF16PtrFromString(command.Path)
	if err != nil {
		return result, err
	}
	arguments := make([]string, len(command.Args))
	for index, argument := range command.Args {
		arguments[index] = syscall.EscapeArg(argument)
	}
	commandLine, err := windows.UTF16PtrFromString(strings.Join(arguments, " "))
	if err != nil {
		return result, err
	}
	var directory *uint16
	if command.Dir != "" {
		directory, err = windows.UTF16PtrFromString(command.Dir)
		if err != nil {
			return result, err
		}
	}
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		return result, err
	}
	defer stdin.Close()
	files := []any{stdin, command.Stdout, command.Stderr}
	var handles [3]windows.Handle
	defer func() {
		for _, handle := range handles {
			if handle != 0 {
				windows.CloseHandle(handle)
			}
		}
	}()
	for index, value := range files {
		file, ok := value.(*os.File)
		if !ok || file == nil {
			return result, errors.New("routing child output must use protected log files")
		}
		current := windows.CurrentProcess()
		if err := windows.DuplicateHandle(current, windows.Handle(file.Fd()), current, &handles[index], 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return result, err
		}
	}
	attributes, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return result, err
	}
	defer attributes.Delete()
	const jobListAttribute = 0x0002000d // PROC_THREAD_ATTRIBUTE_JOB_LIST (Windows 10+).
	if err := attributes.Update(jobListAttribute, unsafe.Pointer(&job), unsafe.Sizeof(job)); err != nil {
		return result, err
	}
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles)); err != nil {
		return result, err
	}
	startup := windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	startup.Flags = windows.STARTF_USESTDHANDLES
	startup.StdInput, startup.StdOutput, startup.StdErr = handles[0], handles[1], handles[2]
	err = windows.CreateProcess(application, commandLine, nil, nil, true, windows.EXTENDED_STARTUPINFO_PRESENT, nil, directory, &startup.StartupInfo, &result)
	return result, err
}

func (child *windowsChild) PID() int { return int(child.pid) }
func (child *windowsChild) Running() bool {
	child.mutex.Lock()
	defer child.mutex.Unlock()
	return child.running
}
func (child *windowsChild) Wait() error { return <-child.done }
func (child *windowsChild) Stop(timeout time.Duration) error {
	child.mutex.Lock()
	if !child.running {
		child.closeJob.Do(func() { windows.CloseHandle(child.job) })
		child.mutex.Unlock()
		return nil
	}
	if err := windows.TerminateJobObject(child.job, 1); err != nil {
		child.mutex.Unlock()
		return err
	}
	child.closeJob.Do(func() { windows.CloseHandle(child.job) })
	child.mutex.Unlock()
	select {
	case <-child.done:
		return nil
	case <-time.After(timeout):
		return errors.New("sing-box job did not stop")
	}
}
