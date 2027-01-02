package xhttp

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"

	"go.farcloser.world/xhttp/internal/trust"
)

type dialer = func(ctx context.Context, network, address string) (net.Conn, error)

// presenter makes the TLS connections of a transport that has an Identity
// or an Authority, or whose servers are Unnamed, each under a tls.Config of
// its own.
//
// net/http would make them from one tls.Config, whose GetClientCertificate
// and VerifyConnection are not told which connection they are asked for,
// and a connection must end with the certificates it was authenticated with
// and with no other's. A connection is tied to its handshake here, where
// both are made. What net/http does for a connection it makes itself is
// done here for it: the name the server is held to, the protocols offered,
// the ten seconds a handshake is given, and the trace of one that fails.
// And what net/http does for every connection is left undone for a server
// that is Unnamed: it is told no name.
type presenter struct {
	// Nil for a transport that presents nothing.
	identity func() (*tls.Certificate, error)
	// The zero one for a transport whose servers crypto/tls verifies.
	authority trust.Authority
	// The level of the keys the authority's servers are held to.
	keys   KeyLevel
	dial   dialer
	shared *tls.Config
	// dated is unset under a Pin, where no date is consulted, the server's
	// or the client's: a pinned server is known by its key, by a client
	// whose clock may be wrong.
	dated bool
	// unnamed is set for servers known by the roots alone, which are told
	// no name.
	unnamed bool
}

// presenting is the Transport.DialTLSContext of a transport under config,
// which has an Identity or an Authority, or is Unnamed.
func presenting(config Config, dial dialer) dialer {
	// Offered by net/http on the tls.Config it is given, which this one is
	// not.
	made := presenterOf(config, dial, "h2", "http/1.1")

	return func(ctx context.Context, network, address string) (net.Conn, error) {
		secured, err := made.connect(ctx, network, address)
		if err != nil {
			// And no *tls.Conn that is nil, which is a net.Conn that is not.
			return nil, err
		}

		return secured, nil
	}
}

// presenterOf makes the TLS connections config asks for over what dial
// makes, each offered those protocols.
func presenterOf(config Config, dial dialer, protocols ...string) *presenter {
	shared := tlsConfig(config)
	shared.NextProtos = protocols
	// A session that is resumed presents no certificate: its connection
	// would be bound by none, and by one that has been renewed since.
	shared.SessionTicketsDisabled = true

	return &presenter{
		identity:  config.Identity,
		authority: trust.Authority(config.Authority),
		keys:      config.Certificates,
		dial:      dial,
		shared:    shared,
		dated:     !config.Pin.set,
		unnamed:   config.Unnamed,
	}
}

func (p *presenter) connect(ctx context.Context, network, address string) (*tls.Conn, error) {
	raw, err := p.dial(ctx, network, address)
	if err != nil {
		return nil, err
	}

	conn, own := trust.Bound(raw), p.shared.Clone()

	if host, _, split := net.SplitHostPort(address); split == nil && !p.unnamed {
		own.ServerName = host
	}

	if alone(ctx) {
		own.NextProtos = nil
	}

	if p.identity != nil {
		own.GetClientCertificate = func(asked *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return present(p.identity, asked, conn, p.dated)
		}
	}

	if p.authority.Set() {
		// The two together and nowhere else: the authority is what verifies,
		// in place of crypto/tls, which calls VerifyConnection whatever the
		// other is set to. The tls.Config they are not set on verifies as
		// any does.
		own.InsecureSkipVerify = true // #nosec G402 -- VerifyConnection holds every handshake to the authority
		own.VerifyConnection = func(state tls.ConnectionState) error {
			refusal := p.authority.Verify(
				state.PeerCertificates, trust.Server, ErrAuthorityMismatch, int(p.keys), ErrWeakKey,
			)
			if refusal == nil {
				conn.Until(state.PeerCertificates[0].NotAfter)
			}

			return refusal
		}
	}

	secured := tls.Client(conn, own)

	within, cancel := context.WithTimeoutCause(ctx, tlsHandshakeTimeout, errHandshakeTimeout)
	defer cancel()

	if err = secured.HandshakeContext(within); err != nil {
		_ = raw.Close()

		err = overdue(within, err)

		// The trace is told what ended the handshake, as net/http tells it
		// of the handshakes it makes: the mark is the returned error's.
		failed(ctx, err)

		return nil, cutShort(err)
	}

	return secured, nil
}

// handshakeTimeoutError is the error of a TLS handshake that did not end
// in the time this package gives one: a timeout, as net/http's own is for
// the handshakes it makes, and no error of a context.
type handshakeTimeoutError struct{}

func (handshakeTimeoutError) Error() string {
	return "the TLS handshake did not end in the " + tlsHandshakeTimeout.String() + " one is given"
}

func (handshakeTimeoutError) Timeout() bool { return true }

func (handshakeTimeoutError) Temporary() bool { return true }

var errHandshakeTimeout error = handshakeTimeoutError{}

// overdue is err, of a handshake made under within, or the handshake's own
// timeout when that is what ended it. crypto/tls gives a handshake its
// context cut short the context's error, a deadline the caller would read
// as its own: within ends for that cause only when the caller's context
// has not ended first.
func overdue(within context.Context, err error) error {
	if errors.Is(err, context.DeadlineExceeded) && errors.Is(context.Cause(within), errHandshakeTimeout) {
		return errHandshakeTimeout
	}

	return err
}

// failed tells the trace of ctx of a handshake that ended in err. net/http
// traces the handshake of a connection it is handed, once it has it: one
// that failed it is never handed, and RoundTrip reads what a handshake
// ended in from the trace.
func failed(ctx context.Context, err error) {
	trace := httptrace.ContextClientTrace(ctx)
	if trace == nil {
		return
	}

	if trace.TLSHandshakeStart != nil {
		trace.TLSHandshakeStart()
	}

	if trace.TLSHandshakeDone != nil {
		trace.TLSHandshakeDone(tls.ConnectionState{}, err)
	}
}

// present asks identity for the certificate of the handshake the server
// asked one in, and has conn end when that certificate does. What it returns
// is a certificate, the key of it, and a key that signs in that handshake:
// crypto/tls sends a certificate before it signs with its key, and sends one
// it has no key for, or whose key has no signature the handshake takes.
func present(
	identity func() (*tls.Certificate, error),
	asked *tls.CertificateRequestInfo,
	conn *trust.Bounded,
	dated bool,
) (*tls.Certificate, error) {
	certificate, err := identity()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIdentity, err)
	}

	if certificate == nil || len(certificate.Certificate) == 0 {
		return nil, fmt.Errorf("%w: Config.Identity gave none", ErrIdentity)
	}

	leaf, err := trust.Leaf(certificate)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIdentity, err)
	}

	signer, signs := certificate.PrivateKey.(crypto.Signer)
	if !signs {
		return nil, fmt.Errorf("%w: Config.Identity gave a certificate with no key that signs", ErrIdentity)
	}

	// Every public key of the standard library has it.
	public, compared := signer.Public().(interface {
		Equal(other crypto.PublicKey) bool
	})
	if !compared || !public.Equal(leaf.PublicKey) {
		return nil, fmt.Errorf("%w: Config.Identity gave a certificate and a key that is not its own", ErrIdentity)
	}

	// Without the authorities the server names: a certificate under none of
	// them is the server's to refuse.
	signing := tls.CertificateRequestInfo{Version: asked.Version, SignatureSchemes: asked.SignatureSchemes}
	if err := signing.SupportsCertificate(certificate); err != nil {
		return nil, fmt.Errorf(
			"%w: Config.Identity gave a certificate whose key does not sign in this handshake: %w", ErrIdentity, err,
		)
	}

	if dated {
		conn.Until(leaf.NotAfter)
	}

	return certificate, nil
}

// hint is the key of what RoundTrip tells a presenter of a request: net/http
// keeps a request's values for the dialing it begins.
type hint struct{}

// hinting marks ctx for a request that asks for a websocket. net/http
// offers such a request's connection HTTP/1.1 alone, and tells no dialer of
// TLS which requests those are. It asks for more than this does, an
// "upgrade" among the Connection header's as well: a request this takes for
// one and net/http does not is made over HTTP/1.1 where it could have been
// over HTTP/2, which is no fault; the other way round would be one.
func hinting(ctx context.Context, req *http.Request) context.Context {
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return context.WithValue(ctx, hint{}, true)
	}

	return ctx
}

// alone reports whether the connection dialed under ctx is to be offered
// HTTP/1.1 alone.
func alone(ctx context.Context) bool {
	return ctx.Value(hint{}) != nil
}
