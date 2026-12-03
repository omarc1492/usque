package api

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type relayFaultConn struct {
	net.Conn
	readErr, writeErr, halfCloseErr error
}

func (c relayFaultConn) Read(p []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	return c.Conn.Read(p)
}
func (c relayFaultConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.Conn.Write(p)
}
func (c relayFaultConn) CloseWrite() error { return c.halfCloseErr }

func TestRelayTCPAbortsFailedConnection(t *testing.T) {
	sentinel := errors.New("connection reset")
	for _, mode := range []string{"read_error", "write_error", "half_close_error", "no_half_close"} {
		t.Run(mode, func(t *testing.T) {
			a, client := net.Pipe()
			b, server := net.Pipe()
			defer a.Close()
			defer b.Close()
			defer client.Close()
			defer server.Close()
			var left, right net.Conn = a, b
			switch mode {
			case "read_error":
				left = relayFaultConn{Conn: a, readErr: sentinel}
				right = relayFaultConn{Conn: b}
			case "write_error":
				right = relayFaultConn{Conn: b, writeErr: sentinel}
			case "half_close_error":
				right = relayFaultConn{Conn: b, halfCloseErr: sentinel}
			}
			done := make(chan struct{})
			go func() { RelayTCP(left, right); close(done) }()
			if mode == "write_error" {
				client.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := client.Write([]byte("request")); err != nil {
					t.Fatal(err)
				}
			} else if mode != "read_error" {
				client.Close()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				// Unblock the old implementation so a failing test leaks no goroutine.
				client.Close()
				server.Close()
				<-done
				t.Fatal("relay left the opposite direction blocked after connection failure")
			}
			server.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := server.Read(make([]byte, 1)); err != io.EOF {
				t.Errorf("upstream connection was not closed: %v", err)
			}
		})
	}
}

func relayTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.AcceptTCP()
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	client.SetDeadline(time.Now().Add(5 * time.Second))
	server.SetDeadline(time.Now().Add(5 * time.Second))
	return client, server
}

func TestRelayTCPPreservesHalfCloseResponse(t *testing.T) {
	client, a := relayTCPPair(t)
	b, server := relayTCPPair(t)
	done := make(chan struct{})
	go func() { RelayTCP(a, b); close(done) }()
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	request, err := io.ReadAll(server)
	if err != nil || string(request) != "request" {
		t.Fatalf("request=%q err=%v", request, err)
	}
	if _, err := server.Write([]byte("response after request EOF")); err != nil {
		t.Fatal(err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(client)
	if err != nil || string(response) != "response after request EOF" {
		t.Fatalf("response=%q err=%v", response, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("finished relay did not exit")
	}
}
