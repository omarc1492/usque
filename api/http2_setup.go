package api

import (
	"context"
	"io"
	"net/http"
	"time"
)

// Match net/http's default dial budget, covering the whole setup request:
// TCP, any outer proxy, TLS, HTTP/2 settings and CONNECT response headers.
const http2SetupTimeout = 30 * time.Second

// Each HTTP/2 tunnel already owns a one-use transport. Stop its setup timer
// at response headers; a Client.Timeout would also expire healthy tunnel IO.
type http2SetupTransport struct {
	*http.Transport
	setupTimeout time.Duration
}

func (t *http2SetupTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	timer := time.AfterFunc(t.setupTimeout, func() { cancel(context.DeadlineExceeded) })
	rsp, err := t.Transport.RoundTrip(req.Clone(ctx))
	if !timer.Stop() {
		// The callback might be running but not have cancelled yet. Resolve
		// that race here so it cannot expire a successfully returned tunnel.
		cancel(context.DeadlineExceeded)
	}
	cause := context.Cause(ctx)
	if err != nil || cause != nil {
		cancel(context.Canceled)
		if rsp != nil && rsp.Body != nil {
			_ = rsp.Body.Close()
		}
		// net/http detaches dials from request cancellation for pooling.
		// This one-use transport must also stop its abandoned setup dial.
		t.CloseIdleConnections()
		if cause != nil {
			return nil, cause
		}
		return nil, err
	}
	rsp.Body = &http2SetupBody{ReadCloser: rsp.Body, cancel: cancel}
	return rsp, nil
}

type http2SetupBody struct {
	io.ReadCloser
	cancel context.CancelCauseFunc
}

func (b *http2SetupBody) Close() error {
	b.cancel(context.Canceled)
	return b.ReadCloser.Close()
}
