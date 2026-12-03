package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// Drop server writes without closing TCP or notifying the client. TCP keepalive
// cannot detect this failure: the peer still reads and acknowledges TCP bytes.
type blackholeConn struct {
	net.Conn
	drop    atomic.Bool
	writes  atomic.Int32
	dropped chan struct{}
}

func (c *blackholeConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	if c.drop.Load() {
		select {
		case c.dropped <- struct{}{}:
		default:
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

type blackholeListener struct {
	net.Listener
	accepted chan<- *blackholeConn
}

func (l *blackholeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	b := &blackholeConn{Conn: c, dropped: make(chan struct{}, 1)}
	l.accepted <- b
	return b, nil
}

func TestHTTP2StalledTunnelRecovers(t *testing.T) {
	opened := make(chan session, 10)
	accepted := make(chan *blackholeConn, 10)
	_, cfg, endpoint, closed := localH2Listener(t, sessionHandler(opened), true, func(l net.Listener) net.Listener {
		return &blackholeListener{Listener: l, accepted: accepted}
	})
	d := newDevice()
	defer d.close()
	cancel, done := startMaintenance(t, MaintainTunnelConfig{
		TLSConfig: cfg, Endpoint: endpoint, Device: d, MTU: 1280,
		UseHTTP2: true, AlwaysReconnect: true, ReconnectDelay: time.Millisecond,
		KeepalivePeriod: 25 * time.Millisecond,
	})
	receive(t, opened)
	first := receive(t, accepted)
	first.drop.Store(true)
	// With the old implementation no HTTP/2 health ping is sent and this
	// connection stays stuck indefinitely. Do not wait for a long TCP timeout.
	receive(t, first.dropped)
	var next session
	select {
	case next = <-opened:
	case <-time.After(20 * time.Second):
		t.Fatal("stalled tunnel did not reconnect after the default 15-second ping deadline")
	}
	receive(t, closed)
	select {
	case d.input <- packet(42):
	case <-time.After(4 * time.Second):
		t.Fatal("device reader stuck after reconnect")
	}
	got := receive(t, next.packets)
	if got[4] != 42 || got[8] != 63 {
		t.Fatalf("bad packet after recovery: %v", got)
	}
	cancel()
	receive(t, done)
	if got := d.maxReaders.Load(); got != 1 {
		t.Fatalf("concurrent device readers after recovery: %d", got)
	}
}

func TestHTTP2HealthyIdleTunnel(t *testing.T) {
	for _, keepalive := range []time.Duration{0, 25 * time.Millisecond} {
		t.Run(keepalive.String(), func(t *testing.T) {
			accepted := make(chan *blackholeConn, 10)
			_, cfg, endpoint, closed := localH2Listener(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}), true, func(l net.Listener) net.Listener {
				return &blackholeListener{Listener: l, accepted: accepted}
			})
			client, err := newHTTP2Client(cfg, endpoint, "https://test.invalid/", keepalive)
			if err != nil {
				t.Fatal(err)
			}
			// Shorten only the test deadline. The reconnect regression above
			// exercises the actual production default without overriding it.
			client.Transport.(*http2SetupTransport).HTTP2.PingTimeout = 100 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://test.invalid/", nil)
			rsp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer rsp.Body.Close()
			c := receive(t, accepted)
			before := c.writes.Load()
			readDone := make(chan error, 1)
			go func() { _, err := io.Copy(io.Discard, rsp.Body); readDone <- err }()
			select {
			case err := <-readDone:
				t.Fatalf("healthy idle response closed: %v", err)
			case <-time.After(400 * time.Millisecond):
			}
			if keepalive > 0 && c.writes.Load() <= before {
				t.Fatal("healthy peer did not receive/acknowledge any idle health checks")
			}
			cancel()
			receive(t, readDone)
			receive(t, closed)
		})
	}
}
