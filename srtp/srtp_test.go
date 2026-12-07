// Copyright 2026 LiveKit, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// 	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package srtp

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	prtp "github.com/pion/rtp"
	"github.com/pion/srtp/v3"
	"github.com/stretchr/testify/require"

	"github.com/livekit/protocol/logger"

	"github.com/livekit/media-sdk/rtp"
)

// Same as rtp.TestSessionEvictsIdleStreams: a peer that keeps changing SSRC must not grow the session without bound.
func TestSessionEvictsIdleStreams(t *testing.T) {
	keys := srtp.SessionKeys{
		LocalMasterKey:   make([]byte, 16),
		LocalMasterSalt:  make([]byte, 14),
		RemoteMasterKey:  make([]byte, 16),
		RemoteMasterSalt: make([]byte, 14),
	}
	conf := &Config{Profile: srtp.ProtectionProfileAes128CmHmacSha1_80, Keys: keys}

	cli, srv := net.Pipe()
	log := logger.GetLogger()
	sender, err := NewSession(log, cli, conf)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sender.Close() })
	sess, err := NewSession(log, srv, conf)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sess.Close() })

	w, err := sender.OpenWriteStream()
	require.NoError(t, err)

	const streams = 10 * rtp.MaxReadStreams

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		running int
		eofs    int
	)
	accepted := make(chan uint32, 1)
	go func() {
		for {
			r, ssrc, err := sess.AcceptStream()
			if err != nil {
				return
			}
			mu.Lock()
			running++
			mu.Unlock()
			wg.Go(func() {
				defer func() {
					mu.Lock()
					running--
					mu.Unlock()
				}()
				var h prtp.Header
				buf := make([]byte, rtp.MTUSize)
				for {
					if _, err := r.ReadRTP(&h, buf); err != nil {
						if err == io.EOF {
							mu.Lock()
							eofs++
							mu.Unlock()
						}
						return
					}
				}
			})
			accepted <- ssrc
		}
	}()

	payload := make([]byte, 160)
	for i := range streams {
		ssrc := uint32(0x1000 + i)
		_, err := w.WriteRTP(&prtp.Header{Version: 2, PayloadType: 8, SequenceNumber: uint16(i), SSRC: ssrc}, payload)
		require.NoError(t, err)
		select {
		case got := <-accepted:
			require.Equal(t, ssrc, got)
		case <-time.After(time.Second):
			t.Fatalf("stream %d was not accepted", i)
		}
	}

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return running <= rtp.MaxReadStreams
	}, time.Second, 5*time.Millisecond, "readers of evicted streams must return")

	mu.Lock()
	require.Equal(t, streams-rtp.MaxReadStreams, eofs)
	mu.Unlock()

	require.NoError(t, sess.Close())
	wg.Wait()
}
