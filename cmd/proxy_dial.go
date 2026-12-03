package cmd

import (
	"context"
	"fmt"
	"net"
	"time"
)

// Match net.Dialer's default Happy Eyeballs delay. Only the two address-family
// workers run concurrently; addresses within each family are tried in order.
const proxyFallbackDelay = 300 * time.Millisecond

func dialProxyTarget(ctx context.Context, network, address string, resolver *net.Resolver, dnsTimeout time.Duration, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if resolver == nil || net.ParseIP(host) != nil {
		return dial(ctx, network, address)
	}
	ips, err := lookupProxyIPs(ctx, resolver, host, dnsTimeout)
	if err != nil {
		return nil, err
	}
	return dialProxyIPs(ctx, network, port, ips, dial)
}

func dialProxyIPs(ctx context.Context, network, port string, ips []net.IP, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	var primary, fallback []net.IP
	for _, ip := range ips {
		if network == "tcp4" && ip.To4() == nil || network == "tcp6" && ip.To4() != nil {
			continue
		}
		if len(primary) == 0 || (ip.To4() != nil) == (primary[0].To4() != nil) {
			primary = append(primary, ip)
		} else {
			fallback = append(fallback, ip)
		}
	}
	if len(primary) == 0 {
		return nil, fmt.Errorf("no address for %s", network)
	}
	if len(fallback) == 0 {
		return dialProxyIPList(ctx, network, port, primary, dial)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result)
	run := func(addresses []net.IP) {
		conn, err := dialProxyIPList(ctx, network, port, addresses, dial)
		select {
		case results <- result{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
		}
	}
	go run(primary)
	timer := time.NewTimer(proxyFallbackDelay)
	defer timer.Stop()
	active := 1
	fallbackStarted := false
	startFallback := func() {
		if !fallbackStarted {
			fallbackStarted = true
			active++
			timer.Stop()
			go run(fallback)
		}
	}
	var firstErr error
	for active > 0 {
		select {
		case r := <-results:
			active--
			if r.err == nil {
				if err := ctx.Err(); err != nil {
					_ = r.conn.Close()
					return nil, err
				}
				return r.conn, nil
			}
			if firstErr == nil {
				firstErr = r.err
			}
			startFallback()
		case <-timer.C:
			startFallback()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, firstErr
}

func dialProxyIPList(ctx context.Context, network, port string, ips []net.IP, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	var firstErr error
	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		if conn != nil {
			_ = conn.Close()
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}
