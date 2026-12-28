package xhttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http/httptrace"
	"net/url"
	"os"
	"sync/atomic"
	"time"
)

// passageTimeout is what a proxy is given, from the connection to it to one
// that is ready for a request: its negotiation, and the TLS handshake with
// the server that follows, which has a time of its own within it.
const passageTimeout = 2 * tlsHandshakeTimeout

// passage is what is known of a request's way through a proxy. It is a value
// of the request's context, which net/http keeps for the dialing it begins.
type passage struct {
	// proxy is the one picked for the request, nil when it goes to its
	// server directly, and when it takes a connection there is already:
	// net/http picks none for a request it has an HTTP/2 connection for.
	proxy atomic.Pointer[url.URL]
	// connected is set once a connection to that proxy is made for the
	// request.
	connected atomic.Bool
	// through is set for a transport that takes proxies. No connection of
	// one has a deadline but a proxy's.
	through bool
}

type passageKey struct{}

// passageOf is ctx's passage, nil when it has none.
func passageOf(ctx context.Context) *passage {
	if way, found := ctx.Value(passageKey{}).(*passage); found {
		return way
	}

	return nil
}

// picked is told the proxy of the request whose context is ctx, or nil.
func picked(ctx context.Context, proxy *url.URL) {
	if way := passageOf(ctx); way != nil {
		way.proxy.Store(proxy)
	}
}

// bounding is dial, with an end to the wait for a proxy: net/http has none
// for a SOCKS5 proxy, and one of a minute for a CONNECT. The end is a
// deadline of the connection and not of a context, since net/http dials on
// for a request that is given up, and that connection counts among those of
// its host until it is closed.
func bounding(dial dialer) dialer {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}

		if way := passageOf(ctx); way != nil && way.proxy.Load() != nil {
			// It fails on a closed connection only, which says so itself.
			_ = conn.SetReadDeadline(time.Now().Add(passageTimeout))

			way.connected.Store(true)
		}

		return conn, nil
	}
}

// got is httptrace's GotConn: a connection a request travels on has no
// deadline. It is lifted whatever proxy was picked for the request that
// takes the connection, which may be none: the connection is one made for
// another request, that was given up while the proxy opened it. And only in
// a transport that takes proxies: the deadline of a connection bound to a
// certificate is the certificate's end.
func (p *passage) got(info httptrace.GotConnInfo) {
	if p.through {
		_ = info.Conn.SetReadDeadline(time.Time{})
	}
}

// stalled is err, of a request that had no connection to travel on, or
// [ErrStalled] when it is the proxy that ran out of its time: one that was
// connected to, since a connection to it that is not made in time is a
// deadline's error too.
func (p *passage) stalled(err error) error {
	proxy := p.proxy.Load()
	if proxy == nil || !p.connected.Load() || !errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}

	return fmt.Errorf("%w: the proxy %s://%s opened no connection to the server within %v: %w",
		ErrStalled, proxy.Scheme, proxy.Host, passageTimeout, err)
}
