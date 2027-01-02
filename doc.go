// Package xhttp is the client side of net/http under a posture. [NewTransport]
// and [NewClient] return the standard library's own types, built from a
// [Config] whose zero value is the strictest setting: whatever is weaker is
// asked for by name. The package keeps no state of its own, so a library
// uses it as a program does: two transports share nothing but what the
// standard library shares, the system's roots and the proxy the environment
// names, which net/http reads once for the process. A transport, and a
// client on one, are safe for concurrent use, as the standard library's are.
//
// # The baseline
//
// A transport made from the zero Config:
//
//   - sends https only. A request with another scheme fails with
//     [ErrCleartext], unless [Config.Cleartext];
//   - speaks TLS 1.3 and agrees its keys with the curve P-384 and ML-KEM-1024
//     together, or not at all ([StrongestPostQuantum]). [AnyPostQuantum], [StrongClassical] and
//     [AnyClassical] each give something of that up for every connection of the
//     transport that names them, and for no other: a program that needs two
//     levels makes two transports. [Obsolete] gives up forward secrecy as
//     well, for a pinned server alone;
//   - takes a server known by keys of ML-DSA-87 or of the curve P-521, and
//     by no other ([StrongestKeys]): its certificate's and, under roots or
//     an authority, that of every certificate of a chain that vouches for
//     it, the root's included. Any other server fails the handshake with
//     [ErrWeakKey], unless [Config.MinKeys] names [StrongKeys] or
//     [AnyKeys]. No public authority issues such a chain: the zero Config
//     is for servers under an authority of the program's own, and a
//     transport for the public web names AnyKeys, and most often AnyPostQuantum
//     with it;
//   - fails with [ErrStalled] an exchange the server leaves waiting for a
//     minute: a request it has stopped taking, one whose response has not
//     begun, and the read of a response body that gets no byte
//     ([Config.StallTimeout]);
//   - waits 30 seconds for a connection and 10 for the TLS handshake, and
//     closes an HTTP/2 connection that answers no ping. It keeps at most
//     100 connections to a host, and a request past them waits for one
//     with no limit but its context. A proxy has 20 seconds, from the
//     connection to it, for the one it opens to the server, whatever
//     [Config.StallTimeout] is: the request fails with [ErrStalled] when
//     the proxy has not opened it by then, and with
//     [ErrHandshakeInterrupted] when it has and the TLS handshake with the
//     server is not done. One that is done, and that no request has taken
//     by then, is closed. A handshake that
//     runs out of its 10 seconds fails as a timeout, a net.Error that says
//     so, and not as the error of the request's context, which has not
//     ended. The exchange as a
//     whole has no limit but the request's context: a response body whose
//     end was not read before that ended is not read to it, and the read
//     fails with the context's cause. The request's body is closed as that
//     context ends, which ends a request whose body was still to give its
//     content;
//   - trusts the system's roots and takes its proxy from the environment,
//     unless [Config.Roots] or [Config.Proxy] say otherwise. A proxy that is
//     given credentials is reached over https, or the request fails with
//     [ErrCleartext]; one that is given none may be reached in cleartext,
//     and sees the host and port it is asked to connect to and no more of
//     an https request. A proxy on this host, whose URL names a loopback
//     address and not a name, is sent its credentials however it is
//     reached: they cross no network.
//
// A transport given a [Pin] is one server's instead: it trusts that server by
// the fingerprint of its certificate, whoever signed it, consults no root,
// takes no proxy, and sends no request to another host. That is for a server
// no authority vouches for, a device with a certificate of its own making.
// A pin from [NewKeyPin] is of the server's public key in place of the
// fingerprint, for a server whose certificate is made anew around a key that
// stays.
//
// A transport given an [Authority] trusts the servers of an authority of the
// program's own instead: each by the one URI its certificate bears, which a
// function of the program's accepts or refuses, and by no host name, under
// roots that may be replaced while the program runs. It consults no other
// root, takes no proxy, and none of its connections outlives the server's
// certificate.
//
// A transport whose servers are unnamed ([Config.Unnamed]) knows them by
// [Config.Roots] alone: any server those roots vouch for, whatever its
// certificate names and whatever host the request is for, and it tells the
// server no name. That is for the servers of an authority whose
// certificates name no host, as a maker's devices have them, under roots
// that vouch for nothing else. It takes no proxy.
//
// A transport given an identity ([Config.Identity]) presents a certificate
// of its own to a server that asks for one: the one the program has at each
// handshake, so that a certificate renewed while the program runs is
// presented from then on. It goes with the system's roots, with
// [Config.Roots], with a [Pin] and with an [Authority]. Such a transport takes no proxy, and none
// of its connections outlives the certificate it presented on it, but under
// a Pin, where no date is consulted: an exchange that is under way when the
// certificate ends fails with [ErrExpired], and the next one makes a new
// connection. A request that asks for a websocket is made over HTTP/1.1,
// as under any transport, and so is one that names the websocket in its
// Upgrade header alone.
//
// A protocol that is not HTTP and is spoken over TLS gets its connections
// from a [Dialer], made by [NewDialer] from the same Config: the levels,
// the way a server is known, unnamed included, and the identity are a
// transport's, and the connection is the caller's once the handshake is
// done.
//
// A transport carries no request that a redirect leads an http.Client to
// from https to anything else, whatever that client's CheckRedirect, and a
// client from [NewClient] follows at most ten: both are [ErrRedirect]. A
// redirect is known by the request net/http makes for it: a program that
// reads a Location and asks again with a request of its own has made a new
// request, and is held to nothing here. A request that a
// redirect leads to tells its server nothing of the address the redirect
// came from: a Referer that names that address is not sent, the one
// net/http's client writes on its own and one a caller set to the same value
// alike, and a Referer of any other value is. [Authorize] adds a token to the requests for
// the hosts its [Credential] names, over https, and to no other request, nor
// to one a redirect from another host led to.
//
// # Errors
//
// A fault the package itself raises wraps one of its sentinels, each named
// for what a caller does on it:
//
//   - [ErrOffline]: the transport was told to be offline. Nothing was dialed.
//   - [ErrCleartext]: the request is not https, or its proxy's credentials
//     would travel a network in cleartext. Fix the URL, or make the
//     transport with Config.Cleartext.
//   - [ErrHandshakeRefused]: the TLS handshake failed, and neither the
//     server's certificate nor the network is the cause. Most often the
//     server has nothing the transport's level accepts, which no retry
//     changes and a weaker [TLSLevel] may. It is no word on who answered:
//     whoever is on the path can end a handshake, and under a [Pin] this is
//     also how a server ends that presents the pinned certificate and does
//     not hold its key. So does a server that presents a certificate
//     crypto/x509 cannot read, however that server is known.
//   - [ErrHandshakeInterrupted]: the TLS handshake did not end, and it is
//     the connection that ended it, closed or reset, or the ten seconds a
//     handshake is given. Ask again: a network that failed may pass. When
//     it does not, the server may be one that hangs up, with no alert, on
//     a hello that offers nothing it has, and a weaker [TLSLevel] may
//     reach it.
//   - [ErrStalled]: the server went silent, in the middle of the request,
//     before its response, or in the middle of its body; or a proxy did,
//     before it opened the connection to the server, and the error names
//     the proxy. What was read of a
//     body is the caller's, and so is asking for the rest.
//   - [ErrRedirect]: a redirect was not followed: it led from https to
//     another scheme, or it was one too many.
//   - [ErrCredential]: [NewCredential] was given what would not arrive as
//     it is, or could never match. Fix the argument the error names.
//   - [ErrPin]: [NewPin] was given what is no host, or no SHA-256
//     fingerprint, or [NewKeyPin] what is no host, no key, or a key of a
//     type no TLS certificate has. Fix the argument the error names.
//   - [ErrPinMismatch]: what a pinned transport met is not the pinned
//     server. Either the request is for another host, and was not sent, or
//     the server presents another certificate than the pinned one, or one
//     of another key: it was replaced, or something stands between. The
//     error has the fingerprint that was presented, of the certificate or
//     of its key; nothing was sent over that connection. That
//     something stands between is not always this error: see
//     [ErrHandshakeRefused].
//   - [ErrWeakKey]: the server is one the transport would trust, but for
//     a key its [KeyLevel] does not take: its certificate's, or one of
//     every chain that vouches for it. The error says which certificate.
//     No retry changes that; the transport is made with the
//     Config.MinKeys that takes the key, or the server is given
//     another. Nothing was sent over that connection.
//   - [ErrAuthorityMismatch]: what a transport that has an [Authority] met
//     is not a server of that authority: its certificate does not chain to
//     the authority's roots of the moment, is out of its dates, or bears a
//     URI the program refuses, or none, or several, or one that does not
//     read back as it is written. The chain has x509's error when x509
//     refused, and the program's own when the program did; nothing was sent
//     over that connection.
//   - [ErrIdentity]: the transport had no certificate to present: its
//     [Config.Identity] failed, with an error that is in the chain, or gave
//     none, or one without the key of it, or one whose key has no signature
//     the handshake takes. Nothing of the request was sent.
//   - [ErrIdentityRefused]: the server turned the transport down for its
//     certificate, the one it presented or the one it did not have. No
//     retry changes that; another certificate may. A server says no more
//     than that it refuses, and with TLS 1.3 says it once the handshake is
//     over for the client, so it is the request that fails with it. A
//     refusal whose alert does not arrive is not this error: the
//     sentinel's own doc says when that is.
//   - [ErrExpired]: the connection reached the end of the certificate the
//     transport presented on it, in the middle of the exchange. Ask again:
//     the next connection presents the certificate there is by then.
//
// Every other error is the standard library's and passes through unchanged.
//
// The retry subpackage wraps any transport with retries of what is safe to
// send again. The resume subpackage carries a download on from the byte
// where its body failed. The limit subpackage holds a transport to a pace,
// and to a number of requests at once. The listen subpackage is the other
// side of a transport that has an Identity: a listener for a server that
// holds its clients to an [Authority], or knows them by their keys.
package xhttp
