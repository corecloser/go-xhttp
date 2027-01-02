package xhttp

import (
	"errors"

	"go.farcloser.world/xhttp/internal/trust"
)

var (
	// ErrOffline is the error of every request through an offline transport.
	ErrOffline = errors.New("offline")
	// ErrCleartext is the error of a request that is not https, or whose
	// proxy is given credentials and is reached neither over https nor at
	// a loopback address, through a transport that was not told to send
	// cleartext.
	ErrCleartext = errors.New("not https")
	// ErrHandshakeRefused is the error of a TLS handshake that failed, when
	// neither the server's certificate, nor the transport's own, nor the
	// network is the cause: most often a server that offers no key exchange,
	// or no TLS version, the transport's [TLSLevel] accepts, whichever side
	// ends the handshake over it.
	// A failure of the server's own in the middle of a handshake is in it
	// too, and may pass at another attempt: nothing tells the two apart.
	// Nor does it say whose doing it was: nothing that ends a handshake is
	// authenticated, and whoever is on the path can end one. Under a [Pin],
	// a server that presents the pinned certificate and cannot prove it
	// holds its key ends in it too, and not in [ErrPinMismatch].
	// Two failures that are of the server's certificate end in it as well:
	// a certificate crypto/x509 cannot read, the server's own or one it
	// presents after it, and one whose key is of no type crypto/tls takes.
	// crypto/tls reads what is presented before anything is asked of it,
	// and gives those failures no type to tell them by. It is so however
	// the server is known, a [Pin] to that very certificate included, and
	// of [UnverifiedFingerprint]; no [TLSLevel] changes it.
	// What a server says once the handshake is done is not in it.
	ErrHandshakeRefused = errors.New("the TLS handshake failed")
	// ErrHandshakeInterrupted is the error of a TLS handshake that did not
	// end, when it is the connection that ended it, or time, and neither
	// side's TLS: the connection was closed or reset in the middle of it,
	// or it did not end in the ten seconds one is given, or in what a proxy
	// left of the twenty it has. It says where a
	// failure came, and not why. A network that failed is in it, which
	// another attempt may pass. So is a server that hangs up, with no alert,
	// on a hello that offers nothing it has: no attempt changes that, and a
	// weaker [TLSLevel] may. What ended the handshake is in the chain, and a
	// handshake out of its time is still a timeout. One the caller's own
	// context ended is not in it, nor is a connection that was never made.
	ErrHandshakeInterrupted = errors.New("the TLS handshake was cut short")
	// ErrStalled is the error of a server that stayed silent for longer than
	// [Config.StallTimeout]: it stopped taking the request, its response did
	// not begin once the request was sent, or the response's body stopped
	// arriving. It is also that of a proxy that opened no connection to the
	// server in the 20 seconds it has for it, whatever StallTimeout is:
	// nothing of the request was sent.
	ErrStalled = errors.New("the server went silent")
	// ErrRedirect is the error of a redirect that is not followed: one that
	// leads from https to another scheme, which no transport carries, and
	// one past the ten a client from [NewClient] follows.
	ErrRedirect = errors.New("redirect refused")
	// ErrCredential is the error of [NewCredential] for what would not
	// arrive as it is, or could never match a request.
	ErrCredential = errors.New("not a credential")
	// ErrPin is the error of [NewPin] for what is no host, or no SHA-256
	// fingerprint, and of [NewKeyPin] for what is no host, for no key, and
	// for a key of a type no TLS certificate has.
	ErrPin = errors.New("not a pin")
	// ErrPinMismatch is the error of a transport that has a [Pin] when what
	// it meets is not the pinned server: a request for another host, which
	// is not sent, or a server that presents another certificate, or one of
	// another key under a pin from [NewKeyPin], with which the TLS
	// handshake is not completed. It is the pin's own refusal and no more:
	// the pinned certificate in the hands of a server that does not hold
	// its key matches the pin, and fails the handshake as
	// [ErrHandshakeRefused].
	ErrPinMismatch = errors.New("not the pinned server")
	// ErrWeakKey is the error of a TLS handshake with a server known by a
	// key the transport's [KeyLevel] does not take ([Config.Certificates]):
	// the key of its certificate, or one of every chain of certificates
	// that vouches for it; or, at [StrongestKeys], a certificate signed
	// otherwise than that level has it. The error says which certificate,
	// and what it has. It is of a server the transport would trust but for
	// that, and the last thing a server is held to: one the roots do not
	// vouch for, that is not the pinned one, or that is not of the
	// authority, by its chain, its URI or the program's word on it, fails
	// as such whatever its keys. The handshake is not completed, and
	// nothing of the request is sent. Asking again changes nothing until
	// the server's certificates do.
	ErrWeakKey = errors.New("a key the transport's level does not take")
	// ErrAuthorityMismatch is the error of a transport that has an
	// [Authority] when the server it meets is not one of that authority's:
	// its certificate does not chain to the roots the authority has at that
	// moment, is out of its dates or is not one for authenticating a server,
	// with x509's error in the chain; or it bears no URI, or more than one,
	// or one that does not read back as the certificate writes it;
	// or the program's own function refused its URI, with that function's
	// error in the chain. The TLS handshake is not completed, and nothing of
	// the request is sent.
	ErrAuthorityMismatch = errors.New("not a server of the authority")
	// ErrIdentity is the error of a TLS handshake for which the transport
	// had no certificate of its own to present: [Config.Identity] returned
	// an error, which is in the chain, or no certificate, or one that
	// cannot be read, or one whose PrivateKey is not a crypto.Signer of
	// the certificate's own key, or one whose key has no signature the
	// handshake takes. The server asked for one, and was given none.
	ErrIdentity = errors.New("no certificate to present")
	// ErrIdentityRefused is the error of a request to a server that turned
	// the transport down for its certificate: the one it presented, or the
	// one the server wanted and was not given. It is what the server said
	// and no more: a server says so with an alert of TLS, which names no
	// reason a client can rely on, and with TLS 1.3 says so once the
	// handshake is done on the client's side, so that it is the request
	// that fails. Asking again changes nothing until the certificate does.
	//
	// It is the server's word when that word arrives, and a refusal does
	// not always come as it. A server that hangs up as it refuses may have
	// its alert lost with the connection, and the error is then the
	// network's, a connection reset or closed. Over HTTP/2, net/http keeps
	// nothing of an alert that comes before the first request is on its
	// way, and the error is then its own. And with TLS 1.2 a server that
	// wants a certificate and is given none has no alert to say so with: it
	// ends the handshake as it ends any it refuses, in
	// [ErrHandshakeRefused].
	ErrIdentityRefused = errors.New("the server refused the client's certificate")
	// ErrExpired is the error of an exchange on a connection that reached
	// the end of a certificate it was authenticated with. A transport that
	// has a [Config.Identity], and no [Pin], closes each connection no later
	// than the certificate it presented on it expires; one that has an
	// [Authority], no later than the server's does. The next request makes
	// a new connection, with the certificates there are then.
	ErrExpired = trust.ErrExpired
)
