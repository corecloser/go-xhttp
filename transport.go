package xhttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"go.farcloser.world/xhttp/internal/trust"
)

// https is the one scheme the baseline sends, and a credential travels.
const https = "https"

// The timeouts and the pool of every transport.
const (
	stallTimeout          = time.Minute // of a Config that names none
	dialTimeout           = 30 * time.Second
	dialKeepAlive         = 30 * time.Second
	tlsHandshakeTimeout   = 10 * time.Second
	idleConnTimeout       = 90 * time.Second
	expectContinueTimeout = time.Second
	// An HTTP/2 connection silent for pingAfter is pinged, and closed when
	// the ping gets no answer within pingTimeout: without it, a connection
	// the network dropped carries request after request to their timeouts.
	pingAfter           = 30 * time.Second
	pingTimeout         = 15 * time.Second
	maxIdleConns        = 100
	maxIdleConnsPerHost = 100
	maxConnsPerHost     = 100
)

type transport struct {
	base      *http.Transport
	pin       Pin
	stall     time.Duration // zero: the server's silence is never an error
	userAgent string
	cleartext bool
	offline   bool
	// presents is set for a transport that has an Identity or an Authority,
	// or whose servers are Unnamed: it makes its TLS connections itself
	// (presenting).
	presents bool
	// proxied is set for a transport that takes proxies.
	proxied bool
}

// NewTransport returns a transport under config, with a connection pool of
// its own. Its CloseIdleConnections is the one http.Client calls. It panics
// on a TLSLevel or a KeyLevel there is none of, and on what a Config cannot
// say together:
// a Pin with Roots, a Proxy or Cleartext; an Identity with a Proxy or
// Cleartext; an Authority with Roots, a Pin, a Proxy or Cleartext; Unnamed
// without Roots, or with a Proxy or Cleartext; and on [Obsolete] without a
// Pin.
func NewTransport(config Config) http.RoundTripper {
	known(config, "a transport")

	// A proxy is another server than the pinned one, one over https would
	// be held to the authority, taken for a server of the roots when those
	// are Unnamed, and presented the certificate; and a cleartext
	// connection has no certificate, and is presented none.
	if direct(config) && (config.Proxy != nil || config.Cleartext) {
		panic("xhttp: a transport with a Pin, an Authority or an Identity, or whose servers are Unnamed, " +
			"takes no proxy and sends nothing in cleartext: Config.Proxy and Config.Cleartext must be unset")
	}

	presents := config.Identity != nil || trust.Authority(config.Authority).Set() || config.Unnamed

	stall := config.StallTimeout
	if stall == 0 {
		stall = stallTimeout
	}

	// The CONNECT that opens a tunnel through a proxy is net/http's own
	// request, and has no other way to the transport's User-Agent.
	var toProxy http.Header
	if config.UserAgent != "" {
		toProxy = http.Header{"User-Agent": {config.UserAgent}}
	}

	dial := (&net.Dialer{Timeout: dialTimeout, KeepAlive: dialKeepAlive}).DialContext

	base := &http.Transport{
		Proxy:                 proxyOf(config),
		ProxyConnectHeader:    toProxy,
		DialContext:           bounding(dial),
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       tlsConfig(config),
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		IdleConnTimeout:       idleConnTimeout,
		ExpectContinueTimeout: expectContinueTimeout,
		MaxIdleConns:          maxIdleConns,
		MaxIdleConnsPerHost:   maxIdleConnsPerHost,
		MaxConnsPerHost:       maxConnsPerHost,
		HTTP2:                 &http.HTTP2Config{SendPingTimeout: pingAfter, PingTimeout: pingTimeout},
	}

	if presents {
		base.DialTLSContext = presenting(config, dial)
	}

	return &transport{
		base:      base,
		pin:       config.Pin,
		stall:     max(stall, 0),
		userAgent: config.UserAgent,
		cleartext: config.Cleartext,
		offline:   config.Offline,
		presents:  presents,
		proxied:   !direct(config),
	}
}

// known panics on what a Config cannot say together of how a server is
// known, which is the program's mistake whatever is made from it: made
// names that, "a transport" or "a Dialer".
func known(config Config, made string) {
	// A pin is what a server is trusted by, in place of any roots.
	if config.Pin.set && config.Roots != nil {
		panic("xhttp: " + made + " with a Pin consults no roots: Config.Roots must be unset")
	}

	// And so is an authority: roots of another kind or a pin beside it
	// would not be consulted.
	if trust.Authority(config.Authority).Set() && (config.Roots != nil || config.Pin.set) {
		panic("xhttp: " + made + " with an Authority trusts by nothing else: " +
			"Config.Roots and Config.Pin must be unset")
	}

	// Roots are all that servers which are Unnamed are known by, and the
	// system's vouch for every server there is. A Pin and an Authority are
	// refused above, with the Roots this cannot be without.
	if config.Unnamed && config.Roots == nil {
		panic("xhttp: " + made + " whose servers are Unnamed knows them by Config.Roots alone, with no Pin " +
			"and no Authority, and never by the system's roots: Config.Roots must be set")
	}

	// An exchange with no forward secrecy is for the one server the program
	// names by its certificate, never for whatever host a request is for.
	if config.TLS == Obsolete && !config.Pin.set {
		panic("xhttp: the Obsolete level is for a pinned server and no other: Config.Pin must be set")
	}
}

// direct reports a Config whose transport dials its servers and nothing
// else: the one TLS configuration it has would hold an https proxy to the
// server's pin or to the authority, take it for a server of roots whose
// servers are Unnamed, and present it the Identity.
func direct(config Config) bool {
	return config.Pin.set || config.Identity != nil || trust.Authority(config.Authority).Set() || config.Unnamed
}

// proxyOf picks a request's proxy as config says, and refuses one that is
// given credentials to send in cleartext over a network: net/http sends
// those of an http proxy as a header, and those of a SOCKS5 proxy as they
// are.
func proxyOf(config Config) func(*http.Request) (*url.URL, error) {
	if direct(config) {
		return nil
	}

	pick := config.Proxy
	if pick == nil {
		pick = http.ProxyFromEnvironment
	}

	return func(req *http.Request) (*url.URL, error) {
		proxy, err := pick(req)

		picked(req.Context(), proxy)

		if err != nil || proxy == nil {
			return proxy, err
		}

		if proxy.User != nil && proxy.Scheme != https && !config.Cleartext && !onThisHost(proxy) {
			return nil, fmt.Errorf("%w: credentials for the proxy %s://%s", ErrCleartext, proxy.Scheme, proxy.Host)
		}

		return proxy, nil
	}
}

// onThisHost reports a proxy whose address is a loopback one, written as
// an address: what is sent to it crosses no network. Not a name, localhost
// included, which is whatever the resolver says; nor an address written
// any other way than net/netip reads one, which a resolver may read
// otherwise.
func onThisHost(proxy *url.URL) bool {
	address, err := netip.ParseAddr(proxy.Hostname())

	return err == nil && address.IsLoopback()
}

func tlsConfig(config Config) *tls.Config {
	// #nosec G402 -- Legacy is Go's own floor, and a transport gets it only by name
	made := &tls.Config{RootCAs: config.Roots}

	if !trust.KeyLevel(int(config.Certificates)) {
		panic(fmt.Sprintf("xhttp: there is no key level %d", config.Certificates))
	}

	// crypto/tls calls it for every handshake, a resumed one included, once
	// it has verified what it verifies: the chains it found are in the state.
	made.VerifyConnection = func(state tls.ConnectionState) error {
		return trust.Held(int(config.Certificates), state.VerifiedChains, ErrWeakKey)
	}

	if config.Pin.set {
		// The pin is what verifies, in place of the chain, the name and the
		// dates: crypto/tls calls VerifyConnection whatever this is set to.
		made.InsecureSkipVerify = true // #nosec G402 -- VerifyConnection holds every handshake to the pin
		made.VerifyConnection = func(state tls.ConnectionState) error {
			if err := config.Pin.verify(state); err != nil {
				return err
			}

			// Known by its key and by no chain: the key is all there is.
			return trust.Held(int(config.Certificates), [][]*x509.Certificate{state.PeerCertificates[:1]}, ErrWeakKey)
		}
	}

	if config.Unnamed {
		// The roots are what verifies, in place of crypto/tls, which holds a
		// server to a name or to nothing: it calls VerifyConnection whatever
		// this is set to.
		made.InsecureSkipVerify = true // #nosec G402 -- VerifyConnection holds every handshake to the roots
		made.VerifyConnection = func(state tls.ConnectionState) error {
			return trust.Unnamed(state.PeerCertificates, config.Roots, int(config.Certificates), ErrWeakKey)
		}
	}

	if !trust.Level(made, int(config.TLS)) {
		panic(fmt.Sprintf("xhttp: there is no TLS level %d", config.TLS))
	}

	return made
}

// RoundTrip implements http.RoundTripper.
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	// The standard transport refuses a request with no URL or no header map,
	// and closes its body.
	if req.URL == nil || req.Header == nil {
		return t.base.RoundTrip(req) //nolint:wrapcheck // the standard library's error, unchanged
	}

	if t.offline {
		closeBody(req)

		return nil, fmt.Errorf("%w: %s was asked", ErrOffline, req.URL.Host)
	}

	if downgraded(req) {
		closeBody(req)

		return nil, fmt.Errorf("%w: from https to %s://%s", ErrRedirect, req.URL.Scheme, req.URL.Host)
	}

	if req.URL.Scheme != https && !t.cleartext {
		closeBody(req)

		return nil, fmt.Errorf("%w: %s://%s", ErrCleartext, req.URL.Scheme, req.URL.Host)
	}

	if t.pin.set && !t.pin.host.is(req.URL) {
		closeBody(req)

		return nil, fmt.Errorf("%w: %s was asked of a transport pinned to %s", ErrPinMismatch, req.URL.Host, t.pin.host)
	}

	// A wait for the server is cut short by cancelling the request, which
	// is what unblocks a transport waiting on a connection gone quiet.
	ctx, cancel := context.WithCancelCause(req.Context())

	awaited, shaken := await(cancel, t.stall), &handshakes{}
	shaken.way.through = t.proxied
	ctx = context.WithValue(ctx, passageKey{}, &shaken.way)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(address string) {
			shaken.asked(address)
			awaited.hold()
		},
		GotConn:          shaken.got,
		TLSHandshakeDone: shaken.done,
		WroteRequest:     awaited.sent,
	})

	if t.presents {
		ctx = hinting(ctx, req)
	}

	resp, err := t.base.RoundTrip(t.outgoing(ctx, req, awaited))

	awaited.answered()

	if err != nil {
		cancel(nil)

		// Whatever the transport made of the cancelled request: over HTTP/2
		// that is the context's error, of a context that is not the
		// caller's.
		if errors.Is(context.Cause(ctx), ErrStalled) {
			return nil, awaited.stalled()
		}

		return nil, shaken.refused(err)
	}

	// The copy's context ends with the body: the caller's own request is the
	// one it gets back.
	resp.Request = req

	switch stream, switched := resp.Body.(io.ReadWriteCloser); {
	case resp.Body == http.NoBody:
		// Nothing is left to read, and a caller leaves what has no body as it
		// is: nothing would ever let go of the request.
		cancel(nil)
	case switched && resp.StatusCode == http.StatusSwitchingProtocols:
		// The connection is the caller's from here, and a quiet connection
		// is not a stalled body.
		resp.Body = &handedOver{ReadWriteCloser: stream, cancel: cancel}
	case t.stall == 0:
		resp.Body = &released{ReadCloser: resp.Body, ctx: ctx, cancel: cancel}
	default:
		resp.Body = watch(ctx, cancel, resp.Body, t.stall)
	}

	return resp, nil
}

// CloseIdleConnections closes the connections no request is using.
func (t *transport) CloseIdleConnections() {
	t.base.CloseIdleConnections()
}

// outgoing is req as it is sent: under ctx, with the transport's User-Agent
// when it has none, without a Referer that names the address a redirect
// came from, and its body read through the wait for the server.
func (t *transport) outgoing(ctx context.Context, req *http.Request, awaited *awaiting) *http.Request {
	// A RoundTripper leaves the caller's request as it is. Not Request.Clone:
	// it copies Trailer, which a caller fills while the body is read.
	sent := req.WithContext(ctx)

	if req.Body != nil && req.Body != http.NoBody {
		sent.Body = sending(ctx, req.Body, awaited)
	}

	// net/http takes the body again from here when it sends a request a
	// second time, on a connection of its pool that turned out closed.
	if req.GetBody != nil {
		sent.GetBody = func() (io.ReadCloser, error) {
			body, err := req.GetBody()
			if err != nil {
				return nil, err //nolint:wrapcheck // the caller's own function, and its error unchanged
			}

			return sending(ctx, body, awaited), nil
		}
	}

	_, named := req.Header["User-Agent"]
	agent, told := t.userAgent != "" && !named, tellsWhereFrom(req)

	if agent || told {
		sent.Header = req.Header.Clone()
	}

	if agent {
		sent.Header.Set("User-Agent", t.userAgent)
	}

	if told {
		sent.Header.Del("Referer")
	}

	return sent
}

// tellsWhereFrom reports a request a redirect leads to whose Referer is the
// address the redirect came from. net/http's client writes that one on its
// own, the whole address with its path and query, for whatever host the
// redirect picked. Nothing tells that one from a Referer a caller set to the
// same address, so neither is sent; one of any other value is.
func tellsWhereFrom(req *http.Request) bool {
	via := req.Response
	if via == nil || via.Request == nil || via.Request.URL == nil {
		return false
	}

	// As net/http writes it: the address without its user and password.
	from := *via.Request.URL
	from.User = nil

	return req.Header.Get("Referer") == from.String()
}

// downgraded reports a request a redirect leads to from https, that is not
// https itself. A client sets Response on a request it makes by following a
// redirect, and that response's Request is the request before. A response
// that names no request is taken for one that came over https.
func downgraded(req *http.Request) bool {
	via := req.Response
	if via == nil || req.URL.Scheme == https {
		return false
	}

	return via.Request == nil || via.Request.URL == nil || via.Request.URL.Scheme == https
}

// closeBody is the part of a RoundTripper's contract that holds on a request
// it refuses: the body is closed all the same.
func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// handshakes keeps what the last TLS handshake made for one request ended
// in: its error, or nil.
type handshakes struct {
	mu   sync.Mutex
	last error
	// carried is set once the request has a connection to travel on: what
	// it fails with from there is no handshake's error, whatever handshake
	// failed meanwhile for a connection it did not wait for.
	carried bool
	way     passage
}

// asked is httptrace's GetConn: net/http asks for a connection each time it
// sends the request, which may be more than once.
func (h *handshakes) asked(string) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.carried = false
}

// got is httptrace's GotConn.
func (h *handshakes) got(info httptrace.GotConnInfo) {
	h.way.got(info)

	h.mu.Lock()
	defer h.mu.Unlock()

	h.carried = true
}

// done is httptrace's TLSHandshakeDone.
func (h *handshakes) done(_ tls.ConnectionState, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.last = err
}

// refused marks err when it is the failure of a handshake made for the
// request: [ErrHandshakeInterrupted] when the network is its cause, and
// [ErrHandshakeRefused] when neither that nor the server's certificate is.
// A failure is told by where it happened and not by its type: of two
// servers with no TLS 1.3, one says so with an alert, and the other answers
// in TLS 1.2 and it is this side that ends the handshake, with an error that
// has no type.
//
// A server that turns the client down for its certificate is not in it, and
// is marked for what it is, wherever it says so: in the handshake with TLS
// 1.2, and after it with TLS 1.3, where the client's side of the handshake
// is done before the server has read the certificate.
func (h *handshakes) refused(err error) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if turnedDown(err) {
		return fmt.Errorf("%w: %w", ErrIdentityRefused, err)
	}

	// The handshake's error itself, in err's chain, of a request that had
	// no connection: one net/http makes for a request may fail while the
	// request travels on another, and an EOF is the same error of both. No
	// error has the nil of a handshake that worked in its chain.
	if h.carried || untrusted(h.last) || named(h.last) {
		return err
	}

	if !errors.Is(err, h.last) {
		return h.way.stalled(err)
	}

	switch {
	case !ofTheNetwork(h.last):
		return fmt.Errorf("%w: %w", ErrHandshakeRefused, err)
	// The error of a connection this package made is marked already.
	case interrupted(h.last) && !errors.Is(err, ErrHandshakeInterrupted):
		return &interruptedError{err}
	default:
		return err
	}
}

// interruptedError is [ErrHandshakeInterrupted] around what cut the
// handshake short. It is a type for what it answers of that error: net/url's
// Error asks the error it holds whether it is a timeout by its methods, and
// not through its chain, and a handshake out of its time is a timeout to a
// client as it is to a transport.
type interruptedError struct {
	err error
}

func (e *interruptedError) Error() string {
	return ErrHandshakeInterrupted.Error() + ": " + e.err.Error()
}

func (e *interruptedError) Unwrap() []error {
	return []error{ErrHandshakeInterrupted, e.err}
}

func (e *interruptedError) Timeout() bool {
	timed, found := errors.AsType[interface {
		error
		Timeout() bool
	}](e.err)

	return found && timed.Timeout()
}

func (e *interruptedError) Temporary() bool {
	passing, found := errors.AsType[interface {
		error
		Temporary() bool
	}](e.err)

	return found && passing.Temporary()
}

// interrupted reports a handshake the network ended, and not its caller:
// crypto/tls gives a handshake its context cut short that context's error,
// and a deadline is a timeout by its type.
func interrupted(err error) bool {
	return ofTheNetwork(err) && !errors.Is(err, context.DeadlineExceeded)
}

// cutShort is err, of a handshake, marked when the network ended it.
func cutShort(err error) error {
	if !interrupted(err) {
		return err
	}

	return &interruptedError{err}
}

// named reports a handshake's failure that has a sentinel of its own, and is
// no refusal.
func named(err error) bool {
	return errors.Is(err, ErrPinMismatch) || errors.Is(err, ErrAuthorityMismatch) ||
		errors.Is(err, ErrWeakKey) || errors.Is(err, ErrIdentity) || errors.Is(err, ErrExpired)
}

func untrusted(err error) bool {
	_, found := errors.AsType[*tls.CertificateVerificationError](err)

	return found
}

// The alerts of TLS by which a server refuses a client for its certificate,
// as Go's server sends them (RFC 8446, section 6.2): the certificate is
// bad, has expired, is of an authority it does not know, or is missing.
// The RFC has others a server may refuse one with (unsupported, revoked,
// unknown, access denied), which no server here has been seen to send.
const (
	alertBadCertificate      = 42
	alertCertificateExpired  = 45
	alertUnknownCA           = 48
	alertCertificateRequired = 116
)

// turnedDown reports an error that is a server's refusal of the client's
// certificate: one of those alerts, received.
//
// crypto/tls gives an alert it received as a *net.OpError of the operation
// "remote error" around a value of a type it does not export, a uint8 that
// is the alert's number, and gives no other way to that number: its
// exported AlertError is QUIC's, and no error is one. The number is read
// from the value for what it is. Were crypto/tls to change how it holds an
// alert, nothing would be taken for a refusal that is none: the error
// would pass as it came, and the tests of a refusal would say so.
//
// Not every refusal comes as one. A server that hangs up on its alert may
// have it lost with the connection, to this client as to any; and
// net/http's HTTP/2 keeps nothing of what ends a connection before its
// first request is on its way.
func turnedDown(err error) bool {
	failed, found := errors.AsType[*net.OpError](err)
	if !found || failed.Op != "remote error" || failed.Err == nil {
		return false
	}

	alert := reflect.ValueOf(failed.Err)
	if alert.Kind() != reflect.Uint8 {
		return false
	}

	switch alert.Uint() {
	case alertBadCertificate, alertCertificateExpired, alertUnknownCA, alertCertificateRequired:
		return true
	default:
		return false
	}
}

// ofTheNetwork reports a handshake that the connection ended, or time did,
// and neither side's TLS: a connection closed or reset, a timeout.
func ofTheNetwork(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	if timed, found := errors.AsType[net.Error](err); found && timed.Timeout() {
		return true
	}

	// crypto/tls gives an alert, received or sent, as an OpError of its own
	// two operations; every other one is the connection's.
	failed, found := errors.AsType[*net.OpError](err)

	return found && failed.Op != "remote error" && failed.Op != "local error"
}

// awaiting fails a request the server leaves waiting for longer than limit:
// for it to take the part of the request's body that was just read, then for
// its response to begin. A limit of zero waits for ever.
type awaiting struct {
	limit time.Duration

	mu    sync.Mutex
	timer *time.Timer
	// whole is set once the request is written whole.
	whole bool
	// over is set once RoundTrip has its answer: net/http may still be
	// writing the request then, and what it reports is no longer waited on.
	over bool
}

func await(cancel context.CancelCauseFunc, limit time.Duration) *awaiting {
	timer := time.AfterFunc(time.Duration(math.MaxInt64), func() { cancel(ErrStalled) })
	timer.Stop()

	return &awaiting{limit: limit, timer: timer}
}

// arm starts the wait, or starts it again: the next move is the server's.
func (a *awaiting) arm() {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.limit != 0 && !a.over {
		a.timer.Reset(a.limit)
	}
}

// hold suspends the wait: the next move is not the server's. It is the
// caller's, to give more of the body, or net/http's, to make a connection for
// a request it sends again.
func (a *awaiting) hold() {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.timer.Stop()
}

// sent is httptrace's WroteRequest: the request is written, or could not be,
// and the wait for the response starts.
func (a *awaiting) sent(written httptrace.WroteRequestInfo) {
	a.mu.Lock()
	a.whole = written.Err == nil
	a.mu.Unlock()

	a.arm()
}

// stalled is the error of a request the wait has ended.
func (a *awaiting) stalled() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.whole {
		return fmt.Errorf("%w: the request was sent, and no response began", ErrStalled)
	}

	return fmt.Errorf("%w: the server stopped taking the request", ErrStalled)
}

// sentBody is a request's body as the transport under this one reads it. The
// time a read takes is the caller's, to produce what it sends, and is not
// counted; the time between two reads is the server's, to take what was
// read, and is.
//
// It is closed when the request's context ends. Over HTTP/1 net/http does not
// return from a request that failed before the read of the body it was in
// has returned, and a body may return only once it is closed.
type sentBody struct {
	io.ReadCloser

	awaited *awaiting
	ctx     context.Context //nolint:containedctx // the request's, kept to read why a read failed
	// forget takes the close back from the request's context.
	forget func() bool
	once   sync.Once
	closed error
	// cut is set when the context closed the body, and net/http had not.
	cut atomic.Bool
}

func sending(ctx context.Context, body io.ReadCloser, awaited *awaiting) *sentBody {
	sent := &sentBody{ReadCloser: body, awaited: awaited, ctx: ctx}
	sent.forget = context.AfterFunc(ctx, func() {
		sent.once.Do(func() {
			sent.cut.Store(true)

			sent.closed = body.Close()
		})
	})

	return sent
}

// Close closes the caller's body once, whoever asks first: net/http, or the
// request's context as it ends.
func (b *sentBody) Close() error {
	b.forget()

	b.once.Do(func() { b.closed = b.ReadCloser.Close() })

	return b.closed
}

func (b *sentBody) Read(into []byte) (int, error) {
	b.awaited.hold()

	read, err := b.ReadCloser.Read(into)

	b.awaited.arm()

	// What a body the context closed fails a read with is the close, and
	// the request's error is the context's. Its end too: a body may say
	// io.EOF once it is closed, and net/http would send the request as
	// whole.
	if err != nil && b.cut.Load() {
		return read, context.Cause(b.ctx) //nolint:wrapcheck // the context's own error, as net/http gives it
	}

	return read, err //nolint:wrapcheck // the caller's own body, and its error unchanged
}

// answered ends the wait: the response began, or the request failed.
func (a *awaiting) answered() {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.over = true
	a.timer.Stop()
}

// watchedBody fails a read that waits longer than limit for a byte. The time
// a caller takes between two reads is its own, and is not counted.
type watchedBody struct {
	// A released body, which lets go of ctx.
	io.ReadCloser

	limit  time.Duration
	timer  *time.Timer
	ctx    context.Context //nolint:containedctx // the request's, kept to read why a read failed
	closed atomic.Bool
}

// watch wraps body. The timer is made here, stopped, and the field never
// written again: a Close from another goroutine is how a caller gives up on
// a read that blocks, and it reads the field while Read arms the timer.
func watch(ctx context.Context, cancel context.CancelCauseFunc, body io.ReadCloser, limit time.Duration) *watchedBody {
	timer := time.AfterFunc(time.Duration(math.MaxInt64), func() { cancel(ErrStalled) })
	timer.Stop()

	return &watchedBody{
		ReadCloser: &released{ReadCloser: body, ctx: ctx, cancel: cancel},
		limit:      limit,
		timer:      timer,
		ctx:        ctx,
	}
}

func (b *watchedBody) Read(buf []byte) (int, error) {
	b.timer.Reset(b.limit)

	read, err := b.ReadCloser.Read(buf)

	b.timer.Stop()

	if err == nil {
		return read, nil
	}

	// Once the watch has fired, a read fails with ErrStalled and nothing
	// else, whatever the body says: over HTTP/2 that is the error of the
	// context cancelled, which is this transport's own and no context of
	// the caller's, and over HTTP/1 a second read finds a closed connection.
	// Its end too: a server may end its response because this side left,
	// and that end can arrive before the connection is closed. A body the
	// caller has closed says so itself. The cause read here is the first
	// one given: the release at a read's error, its end included, comes
	// after it, so an end read before the watch fired is still an end.
	if !b.closed.Load() && errors.Is(context.Cause(b.ctx), ErrStalled) {
		return read, ErrStalled
	}

	return read, err //nolint:wrapcheck // the body's own error, unchanged
}

func (b *watchedBody) Close() error {
	b.closed.Store(true)
	b.timer.Stop()

	return b.ReadCloser.Close() //nolint:wrapcheck // the body's own error, unchanged
}

// released is a body that releases the request's context at its end, as
// net/http's transport releases its own, or when it is closed.
type released struct {
	io.ReadCloser

	ctx    context.Context //nolint:containedctx // the request's, kept to read whether it ended before its body
	cancel context.CancelCauseFunc
	// let is set once this body has released ctx itself: from there its end
	// is no news of the request's.
	let atomic.Bool
}

func (r *released) Read(buf []byte) (int, error) {
	read, err := r.ReadCloser.Read(buf)
	if err == nil {
		return read, nil
	}

	// The end of a body whose request had ended is not that body's end: a
	// server may end its response because this side left, and that end can
	// arrive before the connection is closed. The read fails with what
	// ended the request, as it does when the close comes first.
	if errors.Is(err, io.EOF) && !r.let.Load() {
		if cause := context.Cause(r.ctx); cause != nil {
			err = cause
		}
	}

	r.let.Store(true)
	r.cancel(nil)

	return read, err
}

func (r *released) Close() error {
	err := r.ReadCloser.Close()

	r.let.Store(true)
	r.cancel(nil)

	return err //nolint:wrapcheck // the body's own error, unchanged
}

// handedOver is the connection a protocol switch gave the caller, which
// releases the request's context when closed.
type handedOver struct {
	io.ReadWriteCloser

	cancel context.CancelCauseFunc
}

func (h *handedOver) Close() error {
	err := h.ReadWriteCloser.Close()

	h.cancel(nil)

	return err //nolint:wrapcheck // the body's own error, unchanged
}
