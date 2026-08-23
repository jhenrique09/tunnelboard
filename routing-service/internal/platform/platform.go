package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/tunnelboard/tunnelboard/routing-service/internal/buildinfo"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/install"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/protocol"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/service"
)

type Layout struct {
	ServiceExecutable string
	SingBoxExecutable string
	Config            string
	State             string
	Runtime           string
	SingBoxLog        string
	ServiceLog        string
	Marker            string
	Endpoint          string
}

func (layout Layout) ServicePaths() service.Paths {
	return service.Paths{Config: layout.Config, State: layout.State, Runtime: layout.Runtime, Log: layout.SingBoxLog}
}

type Marker struct {
	SchemaVersion          int    `json:"schema_version"`
	Owner                  string `json:"owner"`
	OwnerSessionID         uint32 `json:"owner_session_id,omitempty"`
	ServiceProtocolVersion int    `json:"service_protocol_version"`
	ServiceVersion         string `json:"service_version"`
	SingBoxVersion         string `json:"sing_box_version"`
	Target                 string `json:"target"`
}

type InstallOptions struct {
	Owner          string
	OwnerSessionID uint32
	SourceService  string
	SourceSingBox  string
	CataloguePath  string
}

func ValidateInstallOptions(options InstallOptions) (install.Catalogue, error) {
	if options.Owner == "" {
		return install.Catalogue{}, errors.New("installation owner is required")
	}
	catalogue, err := install.ReadCatalogue(options.CataloguePath)
	if err != nil {
		return install.Catalogue{}, err
	}
	if err := install.Verify(options.SourceService, catalogue.RoutingService); err != nil {
		return install.Catalogue{}, err
	}
	if err := install.Verify(options.SourceSingBox, catalogue.SingBox); err != nil {
		return install.Catalogue{}, err
	}
	if catalogue.RoutingService.Version != buildinfo.ServiceVersion || catalogue.SingBox.Version != buildinfo.SingBoxVersion {
		return install.Catalogue{}, errors.New("staged resource versions do not match this routing service")
	}
	return catalogue, nil
}

func ReadMarker(path string) (Marker, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return Marker{}, errors.New("routing service installation marker is missing or unsafe")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Marker{}, errors.New("routing service installation marker could not be read")
	}
	var marker Marker
	if err := json.Unmarshal(raw, &marker); err != nil || marker.SchemaVersion != 1 || marker.Owner == "" || marker.ServiceProtocolVersion != buildinfo.ProtocolVersion {
		return Marker{}, errors.New("routing service installation marker is invalid")
	}
	return marker, nil
}

func ownerUID(owner string) (int, error) {
	uid, err := strconv.Atoi(owner)
	if err != nil || uid <= 0 {
		return 0, errors.New("routing service owner UID is invalid")
	}
	return uid, nil
}

func pingEndpoint(endpoint string) error {
	response, err := requestEndpoint(endpoint, protocol.Request{Action: "ping"})
	if err != nil {
		return err
	}
	if !response.OK {
		return errors.New("routing service rejected readiness ping")
	}
	raw, err := json.Marshal(response.Result)
	if err != nil {
		return err
	}
	var result struct {
		ServiceProtocolVersion int    `json:"service_protocol_version"`
		ServiceVersion         string `json:"service_version"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return err
	}
	if result.ServiceProtocolVersion != buildinfo.ProtocolVersion || result.ServiceVersion != buildinfo.ServiceVersion {
		return fmt.Errorf("routing service readiness response does not match the staged build")
	}
	return nil
}

func ServeUntilCancelled(ctx context.Context, owner string, engine *service.Engine) error {
	return serveEndpoint(ctx, owner, engine)
}

func RequireElevated() error { return requireRoot() }
