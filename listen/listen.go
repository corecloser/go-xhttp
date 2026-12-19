// Package listen is the server's side of mutual TLS, for a server whose
// clients are known to it: [New] wraps a listener of the program's into one
// whose connections are under TLS, with a certificate of the server's own
// that is asked for at every handshake, and with a client that presented a
// certificate the server holds it to, by an authority of the program's own
// ([Config.Authority]) or by its public key ([Config.Keys]).
//
//	listener := listen.New(inner, listen.Config{
//		Identity:  identity,
//		Authority: authority,
//	})
//
//	err := server.Serve(listener)
//
// It is the other side of a transport of the module this package is in,
// made with an Identity and an Authority, or an Identity and a Pin from
// NewKeyPin, and takes the same [xhttp.TLSLevel], the same [xhttp.KeyLevel]
// and the same [xhttp.Authority].
//
// # What a server gets
//
// The listener is for [http.Server.Serve], and not for ServeTLS, which
// would put TLS under TLS. The server keeps everything that is its own:
//
//   - its timeouts, the time a handshake is given among them, which is the
//     least of its ReadHeaderTimeout, ReadTimeout and WriteTimeout, and no
//     limit when none is set;
//   - its ErrorLog, where a handshake that was refused is written with the
//     reason: Accept does not make the handshake, the server does, for each
//     connection apart, so that a client that is slow holds no other up;
//   - HTTP/2, which the listener offers with HTTP/1.1, and which Serve
//     speaks on a listener of TLS connections while the server's TLSConfig
//     is nil, or offers it too.
//
// A handler reads who its client is from [http.Request.TLS]: the first of
// PeerCertificates is the client's own, with its one URI under an
// Authority, and its PublicKey under Keys. VerifiedChains is empty: it is
// the listener that verified, and not crypto/tls.
//
// A limit on how many connections are taken, or from where, is a listener
// of the program's own under this one, and so is whatever a program sets on
// a connection itself: the one under a [*tls.Conn] this listener returns is
// around the one it was given, and is not it.
package listen

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"

	"go.farcloser.world/xhttp"
	"go.farcloser.world/xhttp/internal/trust"
)

var (
	errIdentity          = errors.New("listen: no certificate to present")
	errNotOfTheAuthority = errors.New("listen: not a client of the authority")
	errKeyRefused        = errors.New("listen: not a client the program knows by its key")
	errWeakKey           = errors.New("listen: a key the listener's level does not take")
)

// Config is what a listener holds its connections to. Identity is needed,
// and exactly one of Authority and Keys: a server knows its clients one way.
type Config struct {
	// TLS is the level of every connection the listener takes, with the
	// meaning it has for a transport. The zero value is the strictest, and
	// [xhttp.Obsolete] is no level of a listener.
	TLS xhttp.TLSLevel
	// Certificates is the level of the keys a client is known by, with the
	// meaning it has for a transport: under an Authority the keys of a
	// chain that vouches for the client, the root's among them, and under
	// Keys the client's own key. It is held last, to a client the listener
	// would serve but for that: the authority's function, and Keys, have
	// been asked by then. A client whose keys it does not take completes no
	// handshake. The zero value is the strictest.
	Certificates xhttp.KeyLevel
	// Identity is the certificate the listener presents of itself. It is
	// called at every TLS handshake, so a certificate that is renewed while
	// the program runs is the one presented from then on, with no new
	// listener, to every client: one that names a server, and one that
	// dialed an address and names none. The key is the certificate's
	// PrivateKey, a crypto.Signer. An error, or no certificate, fails the
	// handshake. It is called by several goroutines at once, one for each
	// connection, and is to be safe for that.
	Identity func() (*tls.Certificate, error)
	// Authority, when it is not the zero Authority, is the authority whose
	// clients the listener serves: each presents a certificate that chains
	// to the roots the authority has at that handshake, through what the
	// client presents with it, is within its dates, is one for
	// authenticating a client, and bears exactly one URI, which reads back
	// as it is written and which the authority's own function accepts. It
	// is the value a transport takes, and may be the very same one. That
	// function is asked before the client has shown that it holds the
	// certificate's key, which the handshake has it do next: one that
	// keeps whom it was asked about keeps clients that proved nothing.
	//
	// No connection outlives the certificates it was authenticated with:
	// nothing is read from it or written to it past the first to expire of
	// the client's and of the one the listener presented on it. A server
	// closes it then, at once where it was reading from it, as it is
	// between two requests, once it has the whole of one, and over HTTP/2:
	// a handler is told by its request's context. Where it was not, it is
	// the handler's next read or write that fails, and closes it.
	Authority xhttp.Authority
	// Keys, when it is set, is the clients the listener serves by their
	// public keys: it is called at every handshake with the key of the
	// certificate the client presented, an *ecdsa.PublicKey, a
	// *mldsa.PublicKey, an *rsa.PublicKey or an ed25519.PublicKey, and
	// returns nil for a client the program knows. Who signed that
	// certificate, what it says and its dates are not consulted, the
	// listener's own certificate's no more than the client's, and no
	// connection is closed for them: a client known by its key is known by
	// nothing else.
	//
	// The key is the certificate's own, not to be written to. The function
	// is asked before the client has shown that it holds the key, which
	// the handshake has it do next: one that keeps whom it was asked about
	// keeps clients that proved nothing. It is called by several
	// goroutines at once, and is to be safe for that.
	Keys func(key crypto.PublicKey) error
}

type listener struct {
	net.Listener

	shared    *tls.Config
	identity  func() (*tls.Certificate, error)
	authority trust.Authority
	keys      func(key crypto.PublicKey) error
	level     xhttp.KeyLevel
}

// New returns a listener that takes its connections from inner and holds
// each to config. A connection it returns is a [*tls.Conn] whose handshake
// is still to be made, as [tls.NewListener]'s are: [http.Server.Serve]
// makes it. A client the listener does not know completes no handshake,
// and is told so with an alert of TLS: "bad certificate", or with TLS 1.3
// "certificate required" when it presented none. A transport of this
// module reports either as [xhttp.ErrIdentityRefused] when the alert
// reaches it.
//
// It panics on what a Config cannot say: no listener, no Identity, neither
// an Authority nor Keys or both, and a TLSLevel or a KeyLevel there is none
// of.
func New(inner net.Listener, config Config) net.Listener {
	authority := trust.Authority(config.Authority)

	switch {
	case inner == nil:
		panic("listen: there is no listener to take connections from")
	case config.Identity == nil:
		panic("listen: a listener presents a certificate of its own: Config.Identity must be set")
	case authority.Set() == (config.Keys != nil):
		panic(
			"listen: a listener knows its clients one way: exactly one of Config.Authority and Config.Keys must be set",
		)
	}

	// #nosec G402 -- Legacy is Go's own floor, and a listener gets it only by name
	shared := &tls.Config{
		// A certificate from every client, and no word of crypto/tls on it:
		// VerifyConnection is what holds it to the authority, or to the keys.
		ClientAuth: tls.RequireAnyClientCert,
		NextProtos: []string{"h2", "http/1.1"},
		// A session that is resumed presents no certificate: its connection
		// would be bound by none, and by one that has been renewed since.
		SessionTicketsDisabled: true,
	}

	// What a transport gives up to reach a device that has nothing else, a
	// listener has no client to give up for.
	if config.TLS == xhttp.Obsolete || !trust.Level(shared, int(config.TLS)) {
		panic(fmt.Sprintf("listen: there is no TLS level %d for a listener", config.TLS))
	}

	if !trust.KeyLevel(int(config.Certificates)) {
		panic(fmt.Sprintf("listen: there is no key level %d", config.Certificates))
	}

	return &listener{
		Listener:  inner,
		shared:    shared,
		identity:  config.Identity,
		authority: authority,
		keys:      config.Keys,
		level:     config.Certificates,
	}
}

// Accept returns the next connection, under a tls.Config of its own: the
// two functions of one that crypto/tls calls in a handshake are not told
// which connection they are asked for, and a connection must end with the
// certificates it was authenticated with and with no other's.
func (l *listener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err //nolint:wrapcheck // the listener's own error, unchanged: a server tells a temporary one by its type
	}

	conn, own := trust.Bound(raw), l.shared.Clone()

	// Not Certificates: one that is there is served to a client that names
	// no server, in place of what this returns.
	own.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return l.present(conn)
	}

	own.VerifyConnection = func(state tls.ConnectionState) error {
		return l.verify(conn, state)
	}

	return tls.Server(conn, own), nil
}

// present asks for the certificate of one handshake and, under an
// authority, has conn end when that certificate does.
func (l *listener) present(conn *trust.Bounded) (*tls.Certificate, error) {
	certificate, err := l.identity()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errIdentity, err)
	}

	if certificate == nil || len(certificate.Certificate) == 0 {
		return nil, fmt.Errorf("%w: Config.Identity gave none", errIdentity)
	}

	if l.keys != nil {
		return certificate, nil
	}

	leaf, err := trust.Leaf(certificate)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errIdentity, err)
	}

	conn.Until(leaf.NotAfter)

	return certificate, nil
}

// verify holds the client of one handshake to the authority, and has conn
// end when its certificate does; or to the keys, under which nothing ends.
func (l *listener) verify(conn *trust.Bounded, state tls.ConnectionState) error {
	if l.keys == nil {
		err := l.authority.Verify(
			state.PeerCertificates, trust.Client, errNotOfTheAuthority, int(l.level), errWeakKey,
		)
		if err == nil {
			conn.Until(state.PeerCertificates[0].NotAfter)
		}

		return err
	}

	// crypto/tls asks for a certificate and has refused a client that gave
	// none before it asks this.
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("%w: it presented no certificate", errKeyRefused)
	}

	if err := l.keys(state.PeerCertificates[0].PublicKey); err != nil {
		return fmt.Errorf("%w: %w", errKeyRefused, err)
	}

	// Last, as under an authority, and of its own key alone: it is known by
	// that key and by no chain.
	return trust.Held(int(l.level), [][]*x509.Certificate{state.PeerCertificates[:1]}, errWeakKey)
}
