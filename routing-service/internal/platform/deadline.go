// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package platform

import (
	"sync"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
)

const (
	// requestReadTimeout bounds how long a client may take to send its request,
	// so an idle client cannot hold a slot or delay a service stop.
	requestReadTimeout = 10 * time.Second
	// responseWriteTimeout bounds delivering the response; it starts only once
	// the request is handled, so a slow apply still reaches its client.
	responseWriteTimeout = 10 * time.Second
)

// readBounded runs read and calls cancel when it has not returned within
// timeout. cancel never runs after read returned, so it cannot interrupt the
// response that follows. It serves endpoints without native deadlines, such as
// the synchronous Windows named pipe.
func readBounded(timeout time.Duration, read func() (protocol.Request, error), cancel func()) (protocol.Request, error) {
	var mutex sync.Mutex
	finished := false
	timer := time.AfterFunc(timeout, func() {
		mutex.Lock()
		defer mutex.Unlock()
		if !finished {
			cancel()
		}
	})
	request, err := read()
	mutex.Lock()
	finished = true
	mutex.Unlock()
	timer.Stop()
	return request, err
}
