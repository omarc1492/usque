package cmd

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyDialFallsBackBetweenFamilies(t *testing.T) {
	for _, primaryV6 := range []bool{true, false} {
		name := "v4_to_v6"
		if primaryV6 {
			name = "v6_to_v4"
		}
		t.Run(name, func(t *testing.T) {
			ips := []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.1")}
			if !primaryV6 {
				ips[0], ips[1] = ips[1], ips[0]
			}
			winner, peer := net.Pipe()
			defer winner.Close()
			defer peer.Close()
			primaryDone := make(chan struct{})
			var calls atomic.Int32
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				calls.Add(1)
				host, _, _ := net.SplitHostPort(address)
				if host == ips[0].String() {
					defer close(primaryDone)
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return winner, nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, err := dialProxyIPs(ctx, "tcp", "443", ips, dial)
			if err != nil || conn != winner {
				t.Fatalf("conn=%v err=%v", conn, err)
			}
			select {
			case <-primaryDone:
			case <-ctx.Done():
				t.Fatal("losing dial was not cancelled")
			}
			if calls.Load() != 2 {
				t.Errorf("dials=%d, want 2", calls.Load())
			}
			go peer.Write([]byte("ok"))
			conn.SetReadDeadline(time.Now().Add(time.Second))
			data := make([]byte, 2)
			if _, err := io.ReadFull(conn, data); err != nil || string(data) != "ok" {
				t.Fatalf("winner was unusable after dial cancellation: %q %v", data, err)
			}
		})
	}
}

func TestProxyDialUsesLaterSameFamilyAddress(t *testing.T) {
	ips := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")}
	winner, peer := net.Pipe()
	defer winner.Close()
	defer peer.Close()
	calls := 0
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		calls++
		if strings.HasPrefix(address, ips[0].String()+":") {
			return nil, errors.New("first address refused")
		}
		return winner, nil
	}
	conn, err := dialProxyIPs(context.Background(), "tcp", "443", ips, dial)
	if err != nil || conn != winner || calls != 2 {
		t.Fatalf("conn=%v err=%v calls=%d", conn, err, calls)
	}
}

func TestProxyDialAvoidsUnneededFallback(t *testing.T) {
	winner, peer := net.Pipe()
	defer winner.Close()
	defer peer.Close()
	var calls atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) { calls.Add(1); return winner, nil }
	conn, err := dialProxyIPs(context.Background(), "tcp", "443", []net.IP{net.ParseIP("::1"), net.ParseIP("127.0.0.1")}, dial)
	if err != nil || conn != winner || calls.Load() != 1 {
		t.Fatalf("conn=%v err=%v calls=%d", conn, err, calls.Load())
	}
}

func TestProxyDialClosesLateSuccessfulLoser(t *testing.T) {
	late, latePeer := net.Pipe()
	winner, winnerPeer := net.Pipe()
	defer late.Close()
	defer latePeer.Close()
	defer winner.Close()
	defer winnerPeer.Close()
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(address, "[") {
			// Simulate a dial completing just after cancellation.
			<-release
			return late, nil
		}
		return winner, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialProxyIPs(ctx, "tcp", "443", []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.1")}, dial)
	if err != nil || conn != winner {
		t.Fatalf("conn=%v err=%v", conn, err)
	}
	releaseOnce.Do(func() { close(release) })
	latePeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := latePeer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("late winning socket leaked: %v", err)
	}
}

func TestProxyDialHonorsAddressFamily(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			winner, peer := net.Pipe()
			defer winner.Close()
			defer peer.Close()
			calls := 0
			dial := func(_ context.Context, gotNetwork, address string) (net.Conn, error) {
				calls++
				host, _, _ := net.SplitHostPort(address)
				if gotNetwork != network || (net.ParseIP(host).To4() != nil) != (network == "tcp4") {
					t.Errorf("wrong family %s %s", gotNetwork, address)
				}
				return winner, nil
			}
			conn, err := dialProxyIPs(context.Background(), network, "443", []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.1")}, dial)
			if err != nil || conn != winner || calls != 1 {
				t.Fatalf("conn=%v err=%v calls=%d", conn, err, calls)
			}
		})
	}
}

func TestProxyDialBothFailAndCancellation(t *testing.T) {
	ips := []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.1")}
	sentinel := errors.New("unreachable")
	conn, err := dialProxyIPs(context.Background(), "tcp", "443", ips, func(context.Context, string, string) (net.Conn, error) { return nil, sentinel })
	if conn != nil || !errors.Is(err, sentinel) {
		t.Fatalf("conn=%v err=%v", conn, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var called atomic.Bool
	conn, err = dialProxyIPs(ctx, "tcp", "443", ips, func(context.Context, string, string) (net.Conn, error) { called.Store(true); return nil, sentinel })
	if conn != nil || !errors.Is(err, context.Canceled) || called.Load() {
		t.Fatalf("conn=%v err=%v dialCalled=%t", conn, err, called.Load())
	}
}

func TestProxyDialTargetPreservesDNSChoice(t *testing.T) {
	for _, address := range []string{"192.0.2.1:443", "[2001:db8::1]:443", "example.invalid:443"} {
		t.Run(address, func(t *testing.T) {
			var resolver *net.Resolver
			host, _, _ := net.SplitHostPort(address)
			if net.ParseIP(host) != nil {
				resolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
					t.Error("literal IP caused a DNS request")
					return nil, errors.New("unexpected lookup")
				}}
			}
			winner, peer := net.Pipe()
			defer winner.Close()
			defer peer.Close()
			conn, err := dialProxyTarget(context.Background(), "tcp", address, resolver, time.Second, func(_ context.Context, network, target string) (net.Conn, error) {
				if target != address || network != "tcp" {
					t.Errorf("target changed: %s %s", network, target)
				}
				return winner, nil
			})
			if err != nil || conn != winner {
				t.Fatalf("conn=%v err=%v", conn, err)
			}
		})
	}
}

func TestProxyDialTargetDNSDeadline(t *testing.T) {
	var dialled atomic.Bool
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialProxyTarget(ctx, "tcp", "deliberately-unreachable.invalid.:443", resolver, 20*time.Millisecond, func(context.Context, string, string) (net.Conn, error) {
		dialled.Store(true)
		return nil, errors.New("unexpected dial")
	})
	if conn != nil || err == nil || dialled.Load() {
		t.Fatalf("conn=%v err=%v dialCalled=%t", conn, err, dialled.Load())
	}
	if ctx.Err() != nil {
		t.Fatal("DNS lookup consumed the outer request deadline")
	}
}
