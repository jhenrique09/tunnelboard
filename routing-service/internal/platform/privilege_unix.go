// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin || linux

package platform

import (
	"context"
	"errors"
	"os"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/service"
)

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("routing service installation requires an elevated process")
	}
	return nil
}

func RunService(ctx context.Context, owner string, engine *service.Engine) error {
	if err := engine.Initialize(ctx); err != nil {
		return err
	}
	return ServeUntilCancelled(ctx, owner, engine)
}
