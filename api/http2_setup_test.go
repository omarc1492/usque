package api

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/internal"
	"github.com/yosida95/uritemplate/v3"
)

func setupTestClient(t *testing.T, cfg *tls.Config, endpoint *net.TCPAddr, budget time.Duration) *http.Client {
	t.Helper()
	client, err := newHTTP2Client(cfg, endpoint, internal.ConnectURI, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	client.Transport.(*http2SetupTransport).setupTimeout = budget
	return client
}

// Keep the first TCP connection open but discard the server's TLS handshake.
// Later connections are healthy, so maintenance must recover without a restart.
type stallFirstTLSListener struct {
	net.Listener
	first chan *blackholeConn
}

func (l *stallFirstTLSListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil || l.first == nil {
		return c, err
	}
	b := &blackholeConn{Conn: c, dropped: make(chan struct{}, 1)}
	b.drop.Store(true)
	l.first <- b
	l.first = nil
	return b, nil
}

func TestHTTP2SetupTLSStallRetries(t *testing.T) {
	opened := make(chan session, 10)
	firstConn := make(chan *blackholeConn, 1)
	_, cfg, endpoint, closed := localH2Listener(t, sessionHandler(opened), true, func(l net.Listener) net.Listener {
		return &stallFirstTLSListener{Listener: l, first: firstConn}
	})
	d := newDevice()
	defer d.close()
	cancel, done := startMaintenance(t, MaintainTunnelConfig{
		TLSConfig: cfg, Endpoint: endpoint, Device: d, MTU: 1280,
		UseHTTP2: true, AlwaysReconnect: true, ReconnectDelay: time.Millisecond,
		KeepalivePeriod: 25 * time.Millisecond,
	})
	first := receive(t, firstConn)
	defer func() {
		cancel()
		// Also makes the pre-fix failure release its detached, stuck TLS dial.
		first.Close()
		receive(t, done)
	}()
	receive(t, first.dropped)
	var connected session
	select {
	case connected = <-opened:
	case <-time.After(34 * time.Second):
		t.Fatal("TLS setup did not time out and reconnect within the 30-second setup budget")
	}
	// The timed-out TLS socket must close before the successful retry ends.
	receive(t, closed)
	select {
	case d.input <- packet(47):
	case <-time.After(4 * time.Second):
		t.Fatal("device reader stuck after TLS setup failure")
	}
	got := receive(t, connected.packets)
	if got[4] != 47 || got[8] != 63 {
		t.Fatalf("bad packet after TLS setup recovery: %v", got)
	}
	if n := d.maxReaders.Load(); n != 1 {
		t.Fatalf("concurrent device readers after TLS setup recovery: %d", n)
	}
}

func TestHTTP2SetupCONNECTResponseTimeout(t *testing.T) {
	entered := make(chan struct{})
	_, cfg, endpoint, closed := localH2(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		// The HTTP/2 server still acknowledges health pings. Only the
		// CONNECT response is withheld, so connection health is insufficient.
		<-r.Context().Done()
	}), true)
	client := setupTestClient(t, cfg, endpoint, 250*time.Millisecond)
	conn, _, err := connectip.DialH2(context.Background(), client, uritemplate.MustNew(internal.ConnectURI), nil)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("withheld CONNECT response: got %v, want deadline exceeded", err)
	}
	receive(t, entered)
	receive(t, closed)
}

func TestHTTP2SetupSettingsTimeout(t *testing.T) {
	s, cfg, _, _ := localH2(t, http.NotFoundHandler(), true)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", s.TLS.Clone())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	handshake := make(chan error, 1)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		accepted <- c
		err = c.(*tls.Conn).Handshake()
		handshake <- err
		if err == nil {
			// TLS succeeds, but this peer never sends its HTTP/2 settings.
			io.Copy(io.Discard, c)
		}
	}()
	client := setupTestClient(t, cfg, listener.Addr().(*net.TCPAddr), 250*time.Millisecond)
	conn, _, err := connectip.DialH2(context.Background(), client, uritemplate.MustNew(internal.ConnectURI), nil)
	c := receive(t, accepted)
	defer c.Close()
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("withheld HTTP/2 settings: got %v, want deadline exceeded", err)
	}
	if err := receive(t, handshake); err != nil {
		t.Fatalf("TLS did not complete before HTTP/2 settings stall: %v", err)
	}
	receive(t, closed)
}

func TestHTTP2SetupHonorsCallerCancellation(t *testing.T) {
	for _, phase := range []string{"tls", "connect"} {
		for _, deadline := range []bool{false, true} {
			name := phase + "/cancel"
			if deadline {
				name = phase + "/deadline"
			}
			t.Run(name, func(t *testing.T) {
				entered := make(chan struct{})
				firstConn := make(chan *blackholeConn, 1)
				var wrap func(net.Listener) net.Listener
				if phase == "tls" {
					wrap = func(l net.Listener) net.Listener { return &stallFirstTLSListener{Listener: l, first: firstConn} }
				}
				_, cfg, endpoint, closed := localH2Listener(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(entered)
					<-r.Context().Done()
				}), true, wrap)
				ctx, cancel := context.WithCancel(context.Background())
				want := error(context.Canceled)
				if deadline {
					cancel()
					ctx, cancel = context.WithTimeout(context.Background(), 250*time.Millisecond)
					want = context.DeadlineExceeded
				}
				defer cancel()
				client := setupTestClient(t, cfg, endpoint, time.Hour)
				result := make(chan error, 1)
				go func() {
					conn, _, err := connectip.DialH2(ctx, client, uritemplate.MustNew(internal.ConnectURI), nil)
					if conn != nil {
						conn.Close()
					}
					result <- err
				}()
				if phase == "tls" {
					c := receive(t, firstConn)
					defer c.Close()
					receive(t, c.dropped)
				} else {
					receive(t, entered)
				}
				if !deadline {
					cancel()
				}
				if err := receive(t, result); !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
				// Must not leave a detached TLS dial running after cancellation.
				receive(t, closed)
			})
		}
	}
}

func TestHTTP2SetupDeadlineStopsAtResponseHeaders(t *testing.T) {
	opened := make(chan session, 1)
	_, cfg, endpoint, closed := localH2(t, sessionHandler(opened), true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := setupTestClient(t, cfg, endpoint, 250*time.Millisecond)
	conn, _, err := connectip.DialH2(ctx, client, uritemplate.MustNew(internal.ConnectURI), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	s := receive(t, opened)
	// A timeout attached to the full response or its request context would
	// kill the tunnel here, even though setup completed successfully.
	time.Sleep(750 * time.Millisecond)
	if _, err := conn.WritePacket(packet(53)); err != nil {
		t.Fatalf("healthy tunnel expired after setup: %v", err)
	}
	if got := receive(t, s.packets); got[4] != 53 || got[8] != 63 {
		t.Fatalf("bad packet after setup budget elapsed: %v", got)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("healthy tunnel close: %v", err)
	}
	receive(t, closed)
}

func TestHTTP2SetupProxyCONNECTTimeout(t *testing.T) {
	// ProxyFromEnvironment caches process environment. Re-exec only this test
	// so the actual environment-proxy transport branch can be exercised.
	if os.Getenv("USQUE_TEST_SETUP_PROXY") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHTTP2SetupProxyCONNECTTimeout$", "-test.timeout=8s")
		cmd.Env = append(os.Environ(), "USQUE_TEST_SETUP_PROXY=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("proxy setup regression: %v\n%s", err, output)
		}
		return
	}
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	accepted := make(chan net.Conn, 1)
	method := make(chan string, 1)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		c, err := proxy.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		accepted <- c
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		method <- req.Method
		// Withhold the outer proxy's CONNECT response, before origin TLS.
		io.Copy(io.Discard, c)
	}()
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"} {
		t.Setenv(key, "")
	}
	t.Setenv("HTTPS_PROXY", "http://"+proxy.Addr().String())
	client := setupTestClient(t, &tls.Config{}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, 250*time.Millisecond)
	conn, _, err := connectip.DialH2(context.Background(), client, uritemplate.MustNew(internal.ConnectURI), nil)
	c := receive(t, accepted)
	defer c.Close()
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("withheld outer proxy CONNECT: got %v, want deadline exceeded", err)
	}
	if got := receive(t, method); got != http.MethodConnect {
		t.Fatalf("outer proxy received %q, want CONNECT", got)
	}
	receive(t, closed)
}
