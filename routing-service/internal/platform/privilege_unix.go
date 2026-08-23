//go:build darwin || linux

package platform

import (
	"context"
	"errors"
	"os"

	"github.com/tunnelboard/tunnelboard/routing-service/internal/service"
)

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("routing service installation requires an elevated process")
	}
	return nil
}

func RunService(ctx context.Context, owner string, engine *service.Engine) error {
	return ServeUntilCancelled(ctx, owner, engine)
}
