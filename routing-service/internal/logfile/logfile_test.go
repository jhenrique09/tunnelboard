// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package logfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func size(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}

func TestTheWriterKeepsTwoBoundedGenerations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "sing-box.log")
	writer, err := Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("x", 39) + "\n"
	for range 10 {
		if _, err := writer.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if size(t, path) > 100 || size(t, Previous(path)) > 100 {
		t.Fatalf("a generation exceeded its limit: %d %d", size(t, path), size(t, Previous(path)))
	}
	if _, err := os.Stat(Previous(Previous(path))); !os.IsNotExist(err) {
		t.Fatal("more than one previous generation was kept")
	}
}

func TestAFullLogIsRotatedWhenOpened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sing-box.log")
	if err := os.WriteFile(path, []byte(strings.Repeat("y", 200)), 0o640); err != nil {
		t.Fatal(err)
	}
	writer, err := Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if size(t, path) != 0 || size(t, Previous(path)) != 200 {
		t.Fatalf("a full log was not rotated: %d %d", size(t, path), size(t, Previous(path)))
	}
}

func TestTrimInPlaceKeepsAppendingWritersWorking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routing-service.log")
	holder, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.WriteString(strings.Repeat("z", 300)); err != nil {
		t.Fatal(err)
	}
	if err := TrimInPlace(path, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.WriteString("after\n"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "after\n" {
		t.Fatalf("the held file did not continue at its new end: %q %v", raw, err)
	}
	if size(t, Previous(path)) != 100 {
		t.Fatalf("the previous generation is not bounded: %d", size(t, Previous(path)))
	}
	if err := TrimInPlace(path, 100); err != nil || size(t, path) != 6 {
		t.Fatal("a small log was trimmed")
	}
}
