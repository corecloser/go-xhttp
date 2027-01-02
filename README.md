# xhttp

The client side of `net/http` under a posture. `xhttp` returns the standard
library's own types, an `*http.Client` and an `http.RoundTripper`, built from
a `Config` whose zero value is the strictest setting. Whatever is weaker is
asked for by name. It keeps no state of its own, so a library uses it as a
program does.

```go
import (
	"go.farcloser.world/xhttp"
	"go.farcloser.world/xhttp/retry"
)

client := xhttp.NewClient(xhttp.Config{})
client.Transport = retry.NewTransport(client.Transport, retry.Options{Retries: 3})
```

## The baseline

| Protection | The zero `Config` | Asked for by name |
|---|---|---|
| Scheme | https only, `ErrCleartext` otherwise | `Config.Cleartext` |
| Proxy | the environment's; credentials for it over https only, or to a loopback address (`127.0.0.1`, `[::1]`; not the name `localhost`), `ErrCleartext` otherwise | `Config.Proxy`, `Config.Cleartext` |
| Trust | the system's roots | `Config.Roots`; or `Config.Pin`, one server by its certificate's fingerprint or by its public key, and no other host, `ErrPinMismatch` otherwise; or `Config.Authority`, the servers of an authority of your own by the URI in their certificates, `ErrAuthorityMismatch` otherwise; or `Config.Unnamed` with `Config.Roots`, the servers those roots vouch for and no host name |
| TLS | `StrongestPostQuantum`: TLS 1.3, and one key exchange, the curve P-384 with ML-KEM-1024 | `Config.MinTLS`, for the whole transport: `AnyPostQuantum`, the hybrids of ML-KEM-768 as well; `StrongClassical`, P-384 or P-521 alone as well; `AnyClassical`, TLS as Go defaults it; `Obsolete`, under a `Config.Pin` only, the RSA key exchange of TLS 1.2 as well |
| Certificate keys | `StrongestKeys`: ML-DSA-87 or the curve P-521 for every key of a chain, the root's included, each certificate under the root signed with ML-DSA-87 or with ECDSA and SHA-512; under a pin, for the server's own key; `ErrWeakKey` otherwise | `Config.MinKeys`, for the whole transport: `StrongKeys`, the curve P-384, RSA from 3072 bits and the smaller ML-DSA as well; `AnyKeys`, whatever Go verifies |
| Silent server | a request the server stops taking for a minute, a response that has not begun a minute after the request was sent, or a read of its body that waits a minute for a byte, fails with `ErrStalled` | `Config.StallTimeout`, negative to wait for ever |
| Silent proxy | a proxy that has opened no connection to the server 20 seconds after it was connected to fails the request with `ErrStalled` | none |
| Redirects | none from https to anything else, under any `http.Client`; at most 10 under `NewClient`; no `Referer` that names the address a redirect came from, under any `http.Client` | a client of your own, for another limit; a `Referer` of your own that names another address, which is sent |
| Credential | sent over https to the hosts it names, and to no other, nor after a redirect from a host it does not name | the hosts given to `NewCredential` |
| Client certificate | none presented | `Config.Identity`, asked at every handshake; no proxy, and no connection that outlives its certificate |
| Offline | off | `Config.Offline` |

A transport has one TLS level, for every connection it makes: a
program that reaches hosts at two levels makes two transports. A TLS
handshake that fails for another reason than the server's certificate or the
network is `ErrHandshakeRefused`, the one sentinel to test before naming a
weaker level for that server. One the connection ended, or time did, is
`ErrHandshakeInterrupted`: the network's failure, or a server that hangs up
without a word on an offer it has nothing of.

The zero `Config` is for servers of your own. Its one key exchange, the
curve P-384 with ML-KEM-1024, is the only one Go has whose two halves both
stand; a Go server has it, and few others do yet. Its keys, ML-DSA-87 or
P-521 from the root down, are what no public authority issues. A server of
the public web is reached by a transport that says what it gives up:

```go
client := xhttp.NewClient(xhttp.Config{MinTLS: xhttp.AnyPostQuantum, MinKeys: xhttp.AnyKeys})
```

`AnyPostQuantum` still agrees its keys with ML-KEM, at its middle size and with a
curve of 256 bits. A server that has no hybrid is `StrongClassical`'s when it
offers P-384 or P-521, and `AnyClassical`'s when all it offers is an exchange of
256 bits, as many still do. `AnyKeys` takes the certificates the public web
has: the curve P-256, Ed25519 and RSA of 2048 bits are among them. A server is as
good as the best chain there is to it, so one chain the level takes is
enough, beside others it does not. `ErrWeakKey` says which certificate was
refused, and for what.

## One server, by its certificate

A server no authority vouches for, a device with a certificate of its own
making, is trusted by the fingerprint of that certificate and by nothing
else:

```go
pin, err := xhttp.NewPin("192.0.2.10:8443", fingerprint)
if err != nil {
	return err
}

client := xhttp.NewClient(xhttp.Config{Pin: pin})
```

The fingerprint is the SHA-256 of the certificate the server presents, as 64
hexadecimal digits or as `openssl x509 -noout -fingerprint -sha256` prints
it. Who signed the certificate, the name it bears and its dates are not
consulted. A transport that has a pin is that server's alone: a request for
another host or another port is not sent, it takes no proxy, and a server
that presents another certificate is `ErrPinMismatch`, which holds the
fingerprint presented. A certificate that is renewed is another certificate,
and another pin.

A device met for the first time has its fingerprint read from it:

```go
fingerprint, err := xhttp.UnverifiedFingerprint(ctx, "192.0.2.10:8443")
```

Nothing vouches for what that returns: whoever answered at that address
presented it. It is for a person to compare with what the device shows of
itself, on its screen or its label, before it is given to `NewPin`. No
request is sent, and there is no client that trusts a server unread.

A device whose server agrees its keys by RSA and nothing else, as some
embedded ones do, completes no handshake at `AnyClassical`: Go offers that
exchange to nobody. `MinTLS: xhttp.Obsolete` offers it as well, with AES-GCM,
to a pinned server and to no other. Such a session has no forward secrecy:
whoever recorded it reads it the day they have the device's key.

A server known by its key alone, whose certificate is made anew around it,
is pinned to the key instead:

```go
pin, err := xhttp.NewKeyPin("issuer.example:8443", current, next)
```

A server that presents a certificate of any of those public keys is the
pinned one, and everything else of a pin holds. Two keys are for the time a
server's key is being replaced: the one it has and the one it will have,
given to the client ahead of the day. A key is what crypto/x509 gives for a
certificate's, an `*ecdsa.PublicKey` or an `ed25519.PublicKey` for instance.

## The servers of an authority of your own

Where an authority of your own issues the certificates, a server is known by
the URI its certificate bears, a SPIFFE ID for one, and by no host name:

```go
authority := xhttp.NewAuthority(
	func() *x509.CertPool { return roots.Load() },
	func(identity *url.URL) error {
		if identity.String() != "spiffe://example.org/billing" {
			return fmt.Errorf("%s is not the billing service", identity)
		}

		return nil
	},
)

client := xhttp.NewClient(xhttp.Config{Authority: authority})
```

- The transport verifies by itself, at every TLS handshake: the chain to the
  roots the first function returns at that moment, the dates, the usage, and
  that the certificate bears exactly one URI, spelled as it reads back. One
  that `net/url` would write otherwise, with a `#` that nothing follows or a
  scheme in capitals, is refused, so that no two spellings pass for one.
  Roots that are replaced while the program runs are the ones consulted from
  then on, and no roots are never the system's.
- The second function is then asked about that URI, and can only refuse.
  What the URI means is the program's to say, of the whole of it: its
  `Path` is decoded, and its scheme, its user and its query are part of it.
- The host of a request says where the server is, and nothing of who it is.
- Anything else is `ErrAuthorityMismatch`, with x509's error in its chain
  when the chain, the dates or the usage are what failed, and the function's
  when it refused; nothing of the request is sent.
- Such a transport consults no other root and no pin, takes no proxy, the
  environment's included, and sends nothing in cleartext.
- No connection outlives the server's certificate: an exchange under way
  when it ends fails with `ErrExpired`, and the next request makes a new
  connection.

## Servers whose certificates name no host

A maker signs the certificates of its devices under a root of its own, and
names no host in them: a device is at whatever address its network gave it.
`Config.Unnamed` makes `Config.Roots` all such a server is known by:

```go
client := xhttp.NewClient(xhttp.Config{Roots: makers, Unnamed: true})
```

- A server is reached when its certificate chains to `Roots`, through what
  it presents with it, is within its dates and is one for authenticating a
  server: whatever names it bears, and whatever host the request is for.
  It is told no name (SNI).
- Any server the roots vouch for answers for every host, so the roots are
  to vouch for those servers and for nothing else. `NewTransport` panics on
  `Unnamed` without `Roots`, which would be the system's.
- Any other server fails the handshake as it does under roots, with
  crypto/tls's error and x509's in its chain; one whose keys the level does
  not take, with `ErrWeakKey`.
- Such a transport takes no proxy, the environment's included, sends
  nothing in cleartext, and has no `Pin` and no `Authority`. It goes with
  `Config.Identity`, and a `Dialer` is made from it as from any `Config`.
- Where the program can have the certificate of the one device it talks to,
  a `Pin` knows that device, and no other of its maker's.

## A certificate of the client's own

A server that asks its clients for a certificate is presented the one
`Config.Identity` returns, which is asked at every TLS handshake: a
certificate that is renewed while the program runs is the one presented from
then on, with no new transport.

```go
client := xhttp.NewClient(xhttp.Config{
	Roots:    roots,
	Identity: func() (*tls.Certificate, error) { return current.Load(), nil },
})
```

- The key is the certificate's `PrivateKey`, a `crypto.Signer`: one kept in
  hardware does as well as one in memory.
- It goes with the system's roots, with `Config.Roots`, with `Config.Pin`
  and with `Config.Authority`.
- Such a transport takes no proxy, the environment's included, and sends
  nothing in cleartext.
- No connection outlives the certificate that was presented on it: an
  exchange under way when it ends fails with `ErrExpired`, and the next
  request makes a new connection, with the certificate there is by then.
  Under a `Pin` no date is consulted, the client's own included.
- `ErrIdentity` is the function's failure, a certificate whose key has no
  signature the handshake takes included, an ML-DSA key with TLS 1.2 for
  instance; `ErrIdentityRefused` is the server's refusal of the
  certificate, or of a client that has none.

## A protocol that is not HTTP

`NewDialer` makes the TLS connection alone, from the `Config` a transport is
made from, for a protocol that is spoken over TLS and is not HTTP: the same
levels, the same ways to know the server, the same certificate presented.

```go
dialer := xhttp.NewDialer(xhttp.Config{Pin: pin, MinTLS: xhttp.AnyClassical})

conn, err := dialer.DialContext(ctx, "tcp", "device.test:8883")
```

- The connection comes back once the handshake is done, and is the caller's:
  to write to, to give deadlines, to close. It is an `*xhttp.Conn`:
  crypto/tls's connection, with every method it has. A library that tells
  TLS by the type `*tls.Conn`, as `net/smtp` does before it authenticates,
  is given `conn.(*xhttp.Conn).Conn`. No protocol is offered the server
  (ALPN).
- The server is known as a transport knows it: under `Config.Roots` or the
  system's by the host of the address, or by the roots alone when it is
  `Config.Unnamed`, by `Config.Pin`, or by `Config.Authority`. A dialer with
  a `Pin` dials no other address.
- The errors are a transport's. With TLS 1.3 a server refuses the client's
  certificate once the handshake is over for the client: it is then a read
  of the connection that fails with `ErrIdentityRefused`; a read of the
  `*tls.Conn` inside it fails as crypto/tls has it.
- An address with no host is refused, and nothing is dialed.
- With an `Identity` and no `Pin`, and with an `Authority`, the connection
  ends with the certificate it was made with: a read or a write past that
  fails with `ErrExpired`.
- A dialer takes no proxy, the environment's included, and `NewDialer`
  panics on what a `Config` says of requests: `Proxy`, `Cleartext`,
  `UserAgent`, `StallTimeout`.

## The server's side

A server that knows its clients takes its connections from `listen.New`,
which wraps a listener of your own and is served by `http.Server.Serve`:

```go
import "go.farcloser.world/xhttp/listen"

listener := listen.New(inner, listen.Config{
	Identity:  func() (*tls.Certificate, error) { return current.Load(), nil },
	Authority: authority,
})

err := server.Serve(listener)
```

- `Identity` is the server's own certificate, asked at every TLS handshake:
  one that is renewed is presented from then on, with no new listener.
- `Authority` is the value a transport takes. Every client presents a
  certificate, which the listener verifies by itself as a transport does a
  server's: the chain to the roots of the moment, the dates, the usage for
  authenticating a client, exactly one URI spelled as it reads back, and
  then the authority's own function. A handler reads that URI from
  `Request.TLS.PeerCertificates[0].URIs[0]`.
- Nothing is read or written on a connection past the first to expire of
  the client's certificate and the server's own. The server closes it then,
  at once where it was reading from it, and a handler is told by its
  request's context.
- A client the listener does not know completes no handshake. The reason is
  written to the server's `ErrorLog`, and the client is told with an alert
  of TLS, which a transport of this module reports as `ErrIdentityRefused`
  when the alert reaches it.
- `Config.MinTLS` and `Config.MinKeys` are a transport's levels, with the
  same zero values: a client that offers no key exchange of the first, or
  is known by a key the second does not take, completes no handshake. The
  server keeps its timeouts, the time it gives a handshake among them, and
  HTTP/2.

Where the two sides know each other by a key alone, `Keys` takes the place
of the listener's `Authority`, and the transport has a pin of the server's
key:

```go
listener := listen.New(inner, listen.Config{
	Identity: identity,
	Keys: func(key crypto.PublicKey) error {
		if !client.Equal(key) {
			return errUnknownClient
		}

		return nil
	},
})

pin, err := xhttp.NewKeyPin("issuer.example:8443", serverKey)
client := xhttp.NewClient(xhttp.Config{Pin: pin, Identity: identity})
```

The function is asked at every handshake about the public key of the
certificate the client presented, so the keys the program knows may change
while it runs. No chain and no date is consulted, on either side.

## Retries

`retry.NewTransport` wraps any `http.RoundTripper`. It sends a request again
after a failure or a 408, 429, 500, 502, 503 or 504, when the request is
idempotent (GET, HEAD, OPTIONS, TRACE, PUT, DELETE, or one with an
`Idempotency-Key`) and its body can be read again. It waits with a doubling,
jittered backoff up to `Options.MaxBackoff`, obeys `Retry-After` up to
`Options.MaxRetryAfter`, which is `MaxBackoff` unless it is named, and returns
the last attempt's response whatever its status: the status is the caller's
to read, as with any `http.RoundTripper`.

A 429 is taken for a request the server did not act on, so any request is
sent again after one, a POST included. That is how servers that limit a rate
use the status, and not something RFC 6585 promises: a caller whose server
may act on a request and still answer 429 names `Options.Statuses` without
429, and no request is then sent again for one, a GET neither.

A server that turns a request away for a rate in its own way, with a 403 or
with a wait that is not a `Retry-After`, is told by `Options.Limited`: a
function that says of a response whether it is such a refusal, and how long
the server asks to be left. A request so answered is sent again as after a
429, whatever its status and its method, once that wait has passed, and not
at all when the wait is longer than `Options.MaxRetryAfter`:

```go
options := retry.Options{Retries: 3, MaxRetryAfter: time.Minute, Limited: limited}
```

A protocol that names the statuses worth another attempt gives them in
`Options.Statuses`, in place of those six, and marks a POST that may be sent
twice with an `Idempotency-Key` of no value, which puts no header on the
wire. OTLP over HTTP is one:

```go
options := retry.Options{Retries: 3, Statuses: []int{429, 502, 503, 504}}
client.Transport = retry.NewTransport(client.Transport, options)

req.Header["Idempotency-Key"] = nil
```

`Options.Retries` bounds how often a request is sent again, and nothing of
how long an attempt lasts: a server that takes a request and goes silent
holds each attempt until the transport gives up on it. `Options.Within` is
the time a request may be sent again in, counted from the start of its first
attempt. A wait that would not end before it has passed is not begun, and the
answer in hand comes back. It ends no attempt, so a request takes less than
`Within` and the time of its last attempt, and it is no bound on the
response's body, which a deadline on the request's context would be:

```go
options := retry.Options{Retries: 4, Within: 30 * time.Second}
```

A caller that sends again in its own time, a queue emptied at intervals for
one, asks `Options.Delay` for the wait a transport would make: the longer of
the backoff before that retry and of what the response's `Retry-After` asks,
and false when the response asks for longer than `Options.MaxRetryAfter`.

A caller that only says the wait, in an error for one, reads it with
`retry.After`: what the response's `Retry-After` asks for, in seconds or as
a date, with no backoff and no bound.

## A download that carries on

`resume.NewTransport` wraps any `http.RoundTripper`, around the retries. When
a read of a response's body fails before its end, a dropped connection or a
server gone silent, it asks for the rest and the read goes on: the caller
reads the content whole, or gets an error.

```go
import "go.farcloser.world/xhttp/resume"

client := xhttp.NewClient(xhttp.Config{})
transport := retry.NewTransport(client.Transport, retry.Options{Retries: 3})
client.Transport = resume.NewTransport(transport, resume.Options{Retries: 5})
```

- It carries on the response to a GET, answered 200, that names its content
  with a strong validator: an `ETag` that is not weak, or, with no `ETag`, a
  `Last-Modified` at least a second before its `Date`. Every other response
  is its base's, untouched.
- It asks with `Range` from the byte it reached and `If-Range` on the
  validator, and takes a 206 that starts at that byte and names that
  validator again, the `ETag` or the `Last-Modified`. Any other answer ends
  it with the error of the read that failed: the content changed, the server
  serves no range, or its 206 does not say what it was asked on. Nothing is
  spliced, and nothing starts over.
- The content has one length, the first answer's `Content-Length`, or the
  one the first 206 names when that gave none. No byte is given past it, nor
  past the range a 206 names, and a body that ends before it is a read that
  failed, asked for again.
- `Options.Retries` is how many requests for the rest one response gets, all
  told, each after a wait that starts at `Options.Backoff` and doubles up to
  `Options.MaxBackoff`.
- A read that gives up wraps the error of the read that failed, and says
  after it how many requests were made for the rest and what became of the
  last: the error it failed with, the status of an answer that was not the
  rest, or that no more are made. `errors.Is` finds the read's error, and no
  request's. A body that was closed, or whose context is done, says none of
  it.
- A response net/http uncompressed is not carried on, and net/http asks for
  gzip on its own: a caller that wants a compressible content carried on
  asks with `Accept-Encoding: identity`.

## Limits

A client asks a server no faster than it should, and for no more at once,
with the two functions of `limit`, each around any `http.RoundTripper`:

```go
import "go.farcloser.world/xhttp/limit"

client := xhttp.NewClient(xhttp.Config{})
transport := limit.Spaced(client.Transport, time.Minute/100)
transport = retry.NewTransport(transport, retry.Options{Retries: 3})
client.Transport = limit.Parallel(transport, 8)
```

- `limit.Spaced` gives its base the requests an interval apart at least, with
  no burst after an idle stretch. Under the retries, every attempt is spaced.
- `limit.Parallel` carries a count of requests at once at most. A request has
  its place until its response's body is read to its end, fails a read, or is
  closed, so a download counts for as long as it lasts. Around the retries, a
  request keeps its place through all of its attempts. A body that is neither
  read to its end nor closed keeps its place, as it keeps its connection.
- A request that waits for either gives up when its context is done, with the
  context's cause; it was not sent, and the others wait no longer for it.

A limit is its transport's, whatever the host: a program with a limit for
each server makes a transport for each.

The package docs hold the whole contract: `go doc go.farcloser.world/xhttp`,
`go doc go.farcloser.world/xhttp/limit`,
`go doc go.farcloser.world/xhttp/listen`,
`go doc go.farcloser.world/xhttp/resume` and
`go doc go.farcloser.world/xhttp/retry`.

## Developing

Every workflow runs through `just`: `just lint`, `just test`, `just fix`;
`just --list` shows the rest.
