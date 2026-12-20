package xhttp

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"

	"go.farcloser.world/xhttp/internal/trust"
)

// Dialer makes the TLS connections of a protocol that is not HTTP, under
// the posture a transport has: made by [NewDialer], from the [Config] a
// transport is made from. It is safe for concurrent use, and keeps nothing
// between two connections.
type Dialer struct {
	presenter *presenter
	pin       Pin
	offline   bool
}

// NewDialer returns a dialer under config: its TLS level, the level of its
// keys, and the one way it knows a server, by the roots and its host name,
// by a [Pin] or by an [Authority], with the certificate it presents of
// itself when it has an Identity.
//
// It panics as [NewTransport] does on a TLSLevel or a KeyLevel there is none
// of, on a Pin with Roots, on an Authority with Roots or a Pin, and on
// [Obsolete] without a Pin. It panics as well on what a Config says of
// requests, of which a dialer sends none: a Proxy, Cleartext, a UserAgent or
// a StallTimeout. A dialer takes no proxy, the environment's included.
func NewDialer(config Config) *Dialer {
	if config.Proxy != nil || config.Cleartext || config.UserAgent != "" || config.StallTimeout != 0 {
		panic("xhttp: a Dialer makes a TLS connection to the server itself and sends no request: " +
			"Config.Proxy, Config.Cleartext, Config.UserAgent and Config.StallTimeout must be unset")
	}

	if config.Pin.set && config.Roots != nil {
		panic("xhttp: a Dialer with a Pin consults no roots: Config.Roots must be unset")
	}

	if trust.Authority(config.Authority).Set() && (config.Roots != nil || config.Pin.set) {
		panic("xhttp: a Dialer with an Authority trusts by nothing else: Config.Roots and Config.Pin must be unset")
	}

	if config.TLS == Obsolete && !config.Pin.set {
		panic("xhttp: the Obsolete level is for a pinned server and no other: Config.Pin must be set")
	}

	dial := (&net.Dialer{Timeout: dialTimeout, KeepAlive: dialKeepAlive}).DialContext

	return &Dialer{presenter: presenterOf(config, dial), pin: config.Pin, offline: config.Offline}
}

// DialContext connects to address over network, "tcp", "tcp4" or "tcp6" and
// no other, and returns the connection once the TLS handshake is done: the server is
// the one the dialer's Config knows, by then, and nothing was sent it
// before. The address is a host and a port, and the host is the name the
// server is asked for and, under roots, held to: an address with no host,
// which net takes for this machine, is refused, and nothing is dialed.
//
// The connection is a [*Conn], crypto/tls's and what this package adds to
// its Read. It offers the server no protocol (ALPN). It is the caller's to
// close, and to give deadlines: nothing bounds an exchange on it but those. With an
// Identity and no Pin it ends no later than the certificate presented on it
// does, and with an Authority no later than the server's: a read or a write
// past that fails with [ErrExpired].
//
// ctx bounds the connecting and the handshake, within the 30 seconds a
// transport gives the one and the 10 it gives the other, and nothing after.
//
// The errors are a transport's: [ErrOffline] and, for an address that is
// not the pinned server's, [ErrPinMismatch], before anything is dialed;
// [ErrPinMismatch], [ErrAuthorityMismatch], [ErrWeakKey], [ErrIdentity],
// [ErrIdentityRefused] and [ErrHandshakeRefused] of the handshake, and
// crypto/tls's own for a server the roots do not vouch for. A server that
// turns the client down for its certificate with TLS 1.3 says so once the
// handshake is done for the client: it is then a read of the connection
// that fails with [ErrIdentityRefused], see [Conn].
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if d.offline {
		return nil, fmt.Errorf("%w: %s was dialed", ErrOffline, address)
	}

	// Any other has no host a server could be held to, and would end in the
	// words of a handshake that was never begun.
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
	}

	// One that does not split is net's to refuse, in its words.
	if host, _, err := net.SplitHostPort(address); err == nil && host == "" {
		return nil, &net.OpError{Op: "dial", Net: network, Err: &net.AddrError{Err: "missing host", Addr: address}}
	}

	if d.pin.set && !d.pin.host.is(&url.URL{Host: address}) {
		return nil, fmt.Errorf("%w: %s was dialed by a dialer pinned to %s", ErrPinMismatch, address, d.pin.host)
	}

	secured, err := d.presenter.connect(ctx, network, address)
	if err != nil {
		return nil, unmade(ctx, err)
	}

	return &Conn{Conn: secured}, nil
}

// unmade is err, of a connection that was not made under ctx, marked when
// it is a handshake's failure that has no name of its own, as
// handshakes.refused marks a transport's.
func unmade(ctx context.Context, err error) error {
	switch {
	case turnedDown(err):
		return fmt.Errorf("%w: %w", ErrIdentityRefused, err)
	// A handshake cut short by its context refused nothing, and a
	// cancellation is no timeout for ofTheNetwork to tell.
	case ctx.Err() != nil, untrusted(err), ofTheNetwork(err), named(err):
		return err
	default:
		return fmt.Errorf("%w: %w", ErrHandshakeRefused, err)
	}
}

// Conn is a connection a [Dialer] made, and what its DialContext returns as
// a net.Conn: crypto/tls's connection, with every method it has, and a Read
// that names the server's refusal of the client's certificate.
//
// It is not a *tls.Conn, and what tells TLS by that type does not see it as
// one: net/smtp does, and will not authenticate over it. Such a library is
// given the Conn field, the *tls.Conn itself, whose Read is crypto/tls's own
// and names nothing.
type Conn struct {
	*tls.Conn
}

// Read is the connection's, and fails with [ErrIdentityRefused] around
// crypto/tls's error when the server turned the client down for its
// certificate, which TLS 1.3 has arrive at a read.
func (c *Conn) Read(into []byte) (int, error) {
	read, err := c.Conn.Read(into)
	if err != nil && turnedDown(err) {
		err = fmt.Errorf("%w: %w", ErrIdentityRefused, err)
	}

	return read, err
}
