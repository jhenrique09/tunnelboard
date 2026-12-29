// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/buildinfo"
	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/logfile"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/platform"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/service"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/supervisor"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	if len(arguments) == 0 {
		return errors.New("a routing-service mode is required")
	}
	switch arguments[0] {
	case "version":
		return writeJSON(os.Stdout, buildinfo.Current())
	case "validate":
		return validateMode(arguments[1:])
	case "install":
		return installMode(arguments[1:])
	case "uninstall":
		return uninstallMode(arguments[1:])
	case "uninstall-package":
		if len(arguments) != 1 {
			return errors.New("invalid uninstall-package arguments")
		}
		return platform.UninstallPackage()
	case "enable-rootful-podman":
		return enableRootfulPodmanMode(arguments[1:])
	case "service":
		return serviceMode(arguments[1:])
	default:
		return errors.New("unsupported routing-service mode")
	}
}

func validateMode(arguments []string) error {
	flags := flag.NewFlagSet("validate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "-", "candidate configuration path or - for stdin")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("invalid validate arguments")
	}
	var raw []byte
	var err error
	if *path == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024+1))
	} else {
		raw, err = os.ReadFile(*path)
	}
	if err != nil {
		return errors.New("candidate configuration could not be read")
	}
	if len(raw) > 2*1024*1024 {
		return errors.New("candidate configuration exceeds the size limit")
	}
	metadata, err := serviceconfig.Validate(raw)
	if err != nil {
		return err
	}
	return writeJSON(os.Stdout, struct {
		Valid bool `json:"valid"`
		serviceconfig.Metadata
	}{true, metadata})
}

func installMode(arguments []string) error {
	flags := flag.NewFlagSet("install", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	owner := flags.String("owner", "", "installation owner UID or SID")
	ownerSession := flags.Uint("owner-session", 0, "installation owner logon session")
	sourceService := flags.String("source-service", "", "staged routing-service executable")
	sourceSingBox := flags.String("source-sing-box", "", "staged sing-box executable")
	catalogue := flags.String("catalogue", "", "staged resource catalogue")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("invalid install arguments")
	}
	return platform.InstallService(platform.InstallOptions{Owner: *owner, OwnerSessionID: uint32(*ownerSession), SourceService: *sourceService, SourceSingBox: *sourceSingBox, CataloguePath: *catalogue})
}

func uninstallMode(arguments []string) error {
	flags := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	owner := flags.String("owner", "", "installation owner UID or SID")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || *owner == "" {
		return errors.New("invalid uninstall arguments")
	}
	return platform.UninstallService(*owner)
}

func enableRootfulPodmanMode(arguments []string) error {
	flags := flag.NewFlagSet("enable-rootful-podman", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	owner := flags.String("owner", "", "desktop user UID the Podman socket belongs to")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || *owner == "" {
		return errors.New("invalid enable-rootful-podman arguments")
	}
	return platform.EnableRootfulPodman(*owner)
}

func serviceMode(arguments []string) error {
	flags := flag.NewFlagSet("service", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	owner := flags.String("owner", "", "installation owner UID or SID")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || *owner == "" {
		return errors.New("invalid service arguments")
	}
	if err := platform.RequireElevated(); err != nil {
		return err
	}
	layout := platform.DefaultLayout()
	closeLog := serviceLog(layout.ServiceLog)
	defer closeLog()
	marker, err := platform.ReadMarker(layout.Marker)
	if err != nil || marker.Owner != *owner {
		return errors.New("service owner does not match the protected installation marker")
	}
	manager := supervisor.New(supervisor.OSRunner{Binary: layout.SingBoxExecutable}, layout.Config, layout.Runtime, layout.SingBoxLog, 15*time.Second)
	engine := service.New(layout.ServicePaths(), manager, platform.NewResolver(), safeOwnerHint(*owner))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	healthDone := make(chan struct{})
	go func() {
		defer close(healthDone)
		engine.Monitor(ctx)
	}()
	serveError := platform.RunService(ctx, *owner, engine)
	cancel()
	<-healthDone
	return errors.Join(serveError, engine.Shutdown())
}

// serviceLog keeps routing-service.log bounded. launchd and systemd append the
// service's standard output and error to it, so it is trimmed in place at start;
// Windows services have no standard output, so the log is written directly.
func serviceLog(path string) func() {
	if runtime.GOOS != "windows" {
		if err := logfile.TrimInPlace(path, logfile.MaxBytes); err != nil {
			log.Printf("routing service log could not be trimmed: %v", err)
		}
		return func() {}
	}
	writer, err := logfile.Open(path, logfile.MaxBytes)
	if err != nil {
		return func() {}
	}
	log.SetOutput(writer)
	return func() { _ = writer.Close() }
}

func safeOwnerHint(owner string) string {
	if len(owner) <= 8 {
		return owner
	}
	return owner[:4] + "..." + owner[len(owner)-4:]
}

func writeJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(value)
}
