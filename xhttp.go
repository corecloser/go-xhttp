package xhttp

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// Config is what varies between transports. The zero value is the baseline:
// https only, StrongestPostQuantum, StrongestKeys, the system's roots, the
// environment's proxy.
type Config struct {
	// MinTLS is the level of every connection the transport makes.
	MinTLS TLSLevel
	// MinKeys is the level of the keys a server is known by, on every
	// connection the transport makes, to an https proxy included: under
	// roots, named or not, and under an Authority the keys of a chain that
	// vouches for the server, the root's among them, and under a Pin the
	// server's own key. A server whose keys it does not take fails the
	// handshake with [ErrWeakKey]. Under roots the chains are those
	// crypto/x509 found: all of them under Roots, and under the system's
	// what the system's own verifier gives, which on macOS is one.
	MinKeys KeyLevel
	// Roots is the certificate authorities trusted, each server by its host
	// name, unless Unnamed; the system's when nil.
	Roots *x509.CertPool
	// Unnamed makes Roots all a server is known by, for the servers of an
	// authority whose certificates name no host, as a maker's devices have
	// them: the transport completes a TLS handshake with a server whose
	// certificate chains to Roots, is within its dates and is one for
	// authenticating a server, whatever names it bears and whatever host
	// the request is for, and tells the server no name (SNI). Roots is then
	// to vouch for those servers and for nothing else: any server it
	// vouches for answers for every host. Any other server fails the
	// handshake as it does under roots, with crypto/tls's error. Such a
	// transport takes no proxy, the environment's included, and
	// NewTransport panics when Roots is nil, which is the system's, and
	// when Pin, Authority, Proxy or Cleartext is set too.
	Unnamed bool
	// Pin, when it is not the zero Pin, makes the transport one server's:
	// it trusts that server by the fingerprint of its certificate, or by
	// its public key ([NewKeyPin]), in place of any authority, and fails a
	// request for any other host with
	// [ErrPinMismatch]. Such a transport takes no proxy, the environment's
	// included, and NewTransport panics when Roots, Authority, Proxy or
	// Cleartext is set too.
	Pin Pin
	// Authority, when it is not the zero Authority, makes the transport
	// trust the servers of an authority of the program's own, in place of
	// Roots and of any host name: each by the URI in its certificate, which
	// the program accepts or refuses, under the roots the authority has at
	// each handshake. Any other server fails the handshake with
	// [ErrAuthorityMismatch]. Such a transport takes no proxy, the
	// environment's included, and NewTransport panics when Roots, Pin,
	// Proxy or Cleartext is set too. Its connections end no later than the
	// server's certificate does, and an exchange that is under way then
	// fails with [ErrExpired].
	Authority Authority
	// Identity, when it is set, is the certificate the transport presents
	// of itself to a server that asks for one. It is called at every TLS
	// handshake, so a certificate that is renewed while the program runs is
	// the one presented from then on, with no new transport. The key is the
	// certificate's PrivateKey, a crypto.Signer whose Public is the key the
	// certificate holds: one kept in hardware does as well as one in
	// memory. An error, no certificate, a certificate without that key, or
	// one whose key has no signature the handshake takes, an ML-DSA key
	// with TLS 1.2 for instance, fails the handshake with [ErrIdentity],
	// and the server is presented nothing; a server that refuses what it is
	// given fails the request with [ErrIdentityRefused]. It is called by
	// several goroutines at once, one for each connection being made, and
	// is to be safe for that.
	//
	// Such a transport takes no proxy, the environment's included, and
	// NewTransport panics when Proxy or Cleartext is set too. Its
	// connections end no later than the certificate presented on them
	// does, and an exchange that is under way then fails with
	// [ErrExpired]; but with a Pin, under which no date is consulted.
	Identity func() (*tls.Certificate, error)
	// Proxy picks a request's proxy; http.ProxyFromEnvironment when nil,
	// which net/http reads once for the process. A proxy whose URL holds
	// credentials is reached over https only, or the request fails with
	// [ErrCleartext], unless Cleartext. But a proxy on this host: one
	// whose URL names a loopback address, 127.0.0.1 or [::1] for instance,
	// is sent its credentials however it is reached, as they cross no
	// network. The name localhost is not such an address.
	//
	// A proxy that has opened no connection to the server 20 seconds after
	// it was connected to fails the request with [ErrStalled].
	Proxy func(*http.Request) (*url.URL, error)
	// StallTimeout is how long the server may stay silent: before it takes
	// more of the request's body, before its response begins once the
	// request is sent, and then while a read of the response's body waits
	// for a byte. Past it the request, or the read, fails with [ErrStalled].
	// The caller's own time is not counted: what its request body takes to
	// give its content, and what it takes between two reads of the response.
	// Zero is one minute; a negative value waits for ever, with the
	// request's context as the one limit. The wait for a proxy to open the
	// connection to the server is not this one's: see Proxy.
	StallTimeout time.Duration
	// UserAgent is the User-Agent of a request that has no such header,
	// and of the CONNECT that opens a tunnel through a proxy; Go's own
	// when empty.
	UserAgent string
	// Cleartext sends a request that is not https, and a proxy's
	// credentials over a connection that is not, to another host. Without
	// it, either fails the request with [ErrCleartext].
	Cleartext bool
	// Offline fails every request with [ErrOffline], before anything is
	// dialed.
	Offline bool
}

// NewClient returns a client on a transport under config, which follows at
// most ten redirects: one more is [ErrRedirect]. It panics as [NewTransport]
// does.
func NewClient(config Config) *http.Client {
	const most = 10

	return &http.Client{
		Transport: NewTransport(config),
		// via is the requests made so far: the first, and one for each
		// redirect followed.
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) > most {
				return fmt.Errorf("%w: more than %d", ErrRedirect, most)
			}

			return nil
		},
	}
}
