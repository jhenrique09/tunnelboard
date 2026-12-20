// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

// Package logfile keeps the privileged service logs bounded: each log keeps at
// most MaxBytes in its current file and one previous generation beside it.
package logfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// MaxBytes bounds one log generation.
const MaxBytes = 8 * 1024 * 1024

// Previous returns the path of the previous generation of a log.
func Previous(path string) string { return path + ".1" }

// Writer appends to a log file and starts a new generation when the current
// one would exceed its limit. A write error never blocks the writer: logging
// must not stall the process whose output it records.
type Writer struct {
	path    string
	limit   int64
	mutex   sync.Mutex
	file    *os.File
	size    int64
	dropped bool
}

// Open opens path for appending, rotating it first when it is already full.
func Open(path string, limit int64) (*Writer, error) {
	if limit <= 0 {
		limit = MaxBytes
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	writer := &Writer{path: path, limit: limit}
	if err := writer.openLocked(); err != nil {
		return nil, err
	}
	if writer.size >= limit {
		if err := writer.rotateLocked(); err != nil {
			writer.file.Close()
			return nil, err
		}
	}
	return writer, nil
}

func (writer *Writer) openLocked() error {
	file, err := os.OpenFile(writer.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return err
	}
	writer.file, writer.size = file, info.Size()
	return nil
}

func (writer *Writer) rotateLocked() error {
	if writer.file != nil {
		writer.file.Close()
		writer.file = nil
	}
	if err := os.Rename(writer.path, Previous(writer.path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writer.openLocked()
}

// Write appends data, rotating first when the current generation is full.
func (writer *Writer) Write(data []byte) (int, error) {
	writer.mutex.Lock()
	defer writer.mutex.Unlock()
	if writer.file == nil || (writer.size > 0 && writer.size+int64(len(data)) > writer.limit) {
		if err := writer.rotateLocked(); err != nil {
			writer.dropped = true
			return len(data), nil
		}
	}
	written, err := writer.file.Write(data)
	writer.size += int64(written)
	if err != nil {
		writer.dropped = true
	}
	return len(data), nil
}

// Close closes the current generation.
func (writer *Writer) Close() error {
	writer.mutex.Lock()
	defer writer.mutex.Unlock()
	if writer.file == nil {
		return nil
	}
	err := writer.file.Close()
	writer.file = nil
	return err
}

// Copy appends everything from reader until it ends, as the output pump of a
// child process.
func (writer *Writer) Copy(reader io.Reader) {
	_, _ = io.Copy(writer, reader)
}

// TrimInPlace bounds a log that another process holds open for appending,
// such as the service's own standard output under launchd or systemd. When the
// file exceeds limit, its content becomes the previous generation and the file
// is truncated; appending writers continue at its new end.
func TrimInPlace(path string, limit int64) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Size() <= limit {
		return err
	}
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	defer source.Close()
	// Keep the most recent part as the previous generation.
	if _, err := source.Seek(info.Size()-limit, io.SeekStart); err != nil {
		return err
	}
	previous, err := os.OpenFile(Previous(path), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	if _, err := io.Copy(previous, io.LimitReader(source, limit)); err != nil {
		previous.Close()
		return err
	}
	if err := previous.Close(); err != nil {
		return err
	}
	return os.Truncate(path, 0)
}
