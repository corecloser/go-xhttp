package retry

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.farcloser.world/xhttp"
)

// The Backoff and the MaxBackoff of Options that name none.
const (
	defaultBackoff    = 500 * time.Millisecond
	defaultMaxBackoff = 30 * time.Second
)

// Options is what varies between retrying transports. The zero value sends
// each request once.
type Options struct {
	// Retries is how many times at most a request is sent again. Zero
	// sends each request once.
	Retries int
	// Backoff is the wait before the first retry. Zero is half a second.
	Backoff time.Duration
	// MaxBackoff is the longest wait of the backoff's. Zero is 30 seconds.
	MaxBackoff time.Duration
	// MaxRetryAfter is the longest Retry-After obeyed: a response that asks
	// for more is the answer, and its request is not sent again. Zero is
	// MaxBackoff.
	MaxRetryAfter time.Duration
	// Statuses are the response statuses a request is sent again for,
	// which a protocol that names its own sets. None is 408, 429, 500,
	// 502, 503 and 504. With 429 among them a request answered 429 is
	// sent again whatever its method; without it none is, a GET neither.
	Statuses []int
	// Limited, when there is one, is asked of each answer that could be
	// sent again for, whatever its status: whether the server turned the
	// request away for the rate of the requests, and how long it asks to
	// be left, zero when it does not say. A server that says so in its
	// own way is told by it: with a status that is none of Statuses, or
	// a wait that is not a Retry-After. A request so answered is sent
	// again whatever its status and its method, as after a 429, once that
	// wait has passed, and not at all when it is longer than
	// MaxRetryAfter. A transport calls it with the answer before anything
	// is read of it, from the goroutine of each request: it is safe for
	// concurrent use, and what it reads of the body it gives back.
	Limited func(resp *http.Response) (wait time.Duration, limited bool)
	// Within is the time, counted from the start of a request's first
	// attempt, in which it may be sent again: a wait that would not end
	// before it has passed is not begun, and the answer in hand is the
	// request's. It ends no attempt and no wait that has begun: the last
	// attempt begins before it has passed, and a request takes less than
	// Within and the time of that attempt. It is no bound on the body of
	// the answer. Zero is no bound.
	Within time.Duration
}

// NewTransport returns a transport that carries each request through base,
// and again as the package doc says. Its CloseIdleConnections forwards to
// base. It panics on a nil base, and on Options with a negative field or a
// status that is not from 100 to 999: a count or a wait below zero has no
// meaning to give, and no response has such a status.
func NewTransport(base http.RoundTripper, options Options) http.RoundTripper {
	if base == nil {
		panic("retry: NewTransport needs a transport to carry the attempts")
	}

	if options.Retries < 0 || options.Backoff < 0 || options.MaxBackoff < 0 || options.MaxRetryAfter < 0 ||
		options.Within < 0 {
		panic(fmt.Sprintf("retry: NewTransport needs Options with no negative field, and was given %+v", options))
	}

	// The bounds net/http holds a server's own WriteHeader to.
	const lowest, highest = 100, 999

	for _, status := range options.Statuses {
		if status < lowest || status > highest {
			panic(fmt.Sprintf("retry: NewTransport needs statuses from %d to %d, and was given %d",
				lowest, highest, status))
		}
	}

	made := &transport{
		base:    base,
		retries: options.Retries,
		within:  options.Within,
		waits:   options.waits(),
		// A copy: the caller's slice is the caller's to write to.
		statuses: slices.Clone(options.Statuses),
	}

	if len(made.statuses) == 0 {
		made.statuses = []int{
			http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
			http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout,
		}
	}

	return made
}

// Delay is how long a transport made of these Options waits before the
// given retry, the first being 1, after an attempt that resp answered, or
// one that failed when resp is nil: the wait of the package doc, drawn anew
// at each call. When resp asks, with Retry-After, for longer than
// MaxRetryAfter, ok is false and there is no wait: a transport does not
// send again then. Limited, when there is one, is asked of resp, and its
// wait counts as the Retry-After does: a Limited that reads the body is
// given a resp whose body the caller has not read.
//
// It is for a caller that sends again in its own time, a queue emptied at
// intervals for one, and owes a server the same waits. Whether there is
// anything to send again is that caller's to know: Retries, Statuses, Within
// and the status of resp have no part in the wait, and are not read.
//
// Delay panics on a retry below 1, and on a negative Backoff, MaxBackoff or
// MaxRetryAfter.
func (o Options) Delay(retry int, resp *http.Response) (wait time.Duration, ok bool) {
	if retry < 1 || o.Backoff < 0 || o.MaxBackoff < 0 || o.MaxRetryAfter < 0 {
		panic(fmt.Sprintf(
			"retry: Delay needs a retry from 1, the first, and no negative wait, and was given retry %d, "+
				"Backoff %v, MaxBackoff %v, MaxRetryAfter %v",
			retry,
			o.Backoff,
			o.MaxBackoff,
			o.MaxRetryAfter,
		))
	}

	waits := o.waits()

	var asked time.Duration

	if resp != nil {
		asked, _ = waits.asked(resp)
	}

	return waits.before(retry, asked)
}

// waits are the waits of Options whose own are not negative: what they name,
// or the default.
func (o Options) waits() waits {
	made := waits{first: o.Backoff, longest: o.MaxBackoff, obeys: o.MaxRetryAfter, limited: o.Limited}

	if made.first == 0 {
		made.first = defaultBackoff
	}

	if made.longest == 0 {
		made.longest = defaultMaxBackoff
	}

	// After MaxBackoff has its own default, which this one is then.
	if made.obeys == 0 {
		made.obeys = made.longest
	}

	return made
}

type transport struct {
	base    http.RoundTripper
	retries int
	// within is the time from the first attempt in which a wait may end,
	// zero for no bound.
	within   time.Duration
	waits    waits
	statuses []int
}

// waits are the first and the longest wait of the backoff's, the longest
// Retry-After obeyed, and what tells an answer that turns a request away
// for a rate, if anything does.
type waits struct {
	first   time.Duration
	longest time.Duration
	obeys   time.Duration
	limited func(resp *http.Response) (time.Duration, bool)
}

// RoundTrip implements http.RoundTripper.
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Asked before the request is the base's: once it is, a read of its
	// body may be writing the Trailer this looks at. A request with no URL
	// or no header map is the base's to refuse, once.
	if req.URL == nil || req.Header == nil || !rewindable(req) {
		return t.base.RoundTrip(req) //nolint:wrapcheck // the base's own error, unchanged
	}

	began := time.Now()

	resp, err := t.base.RoundTrip(req)

	for retry := 1; retry <= t.retries; retry++ {
		wait, again := t.wait(req, resp, err, retry, began)
		if !again {
			break
		}

		// Before the answer in hand is given up: a request whose body cannot
		// be read again after all keeps the answer it has.
		sent, rewindErr := rewound(req)
		if rewindErr != nil {
			slog.LogAttrs(req.Context(), slog.LevelDebug, "an HTTP request's body could not be read again",
				slog.String("method", req.Method), slog.String("host", req.URL.Host), slog.Any("error", rewindErr))

			break
		}

		// What the attempt ended in: its error, or the status of a response,
		// which is given up here.
		status := release(resp)

		t.log(req, status, err, retry, wait)

		if stopped := sleep(req.Context(), wait); stopped != nil {
			// The body taken for an attempt that will not be made.
			if sent.Body != nil {
				_ = sent.Body.Close()
			}

			return nil, interrupted(stopped, status, err)
		}

		resp, err = t.base.RoundTrip(sent)
	}

	if resp != nil {
		// The caller gets its own request back, not a retry's copy.
		resp.Request = req
	}

	return resp, err //nolint:wrapcheck // the base's own error, unchanged
}

// release gives up a response, if there is one, and returns its status.
// Closed and not read: a read waits for what the server has yet to send, for
// as long as the server likes.
func release(resp *http.Response) int {
	if resp == nil {
		return 0
	}

	// Some transports give a response with no content a nil Body, which
	// net/http's client takes for an empty one.
	if resp.Body != nil {
		_ = resp.Body.Close()
	}

	return resp.StatusCode
}

// CloseIdleConnections forwards to base.
func (t *transport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// wait is how long to wait before sending req, whose first attempt began at
// began, again after an attempt that ended in resp or err, and whether to
// send it again at all.
func (t *transport) wait(
	req *http.Request,
	resp *http.Response,
	err error,
	retry int,
	began time.Time,
) (time.Duration, bool) {
	var asked time.Duration

	switch {
	// A context that is done already: the answer in hand, whatever it is.
	case req.Context().Err() != nil:
		return 0, false
	case err != nil:
		// An attempt that failed has no answer to read, whatever its base
		// gave with the error: net/http's client drops such a response.
		if permanent(err) || !idempotent(req) && !unsent(err) {
			return 0, false
		}
	// No response and no error is a base that broke its contract: its
	// answer goes back as it is.
	case resp == nil:
		return 0, false
	default:
		var limited bool

		asked, limited = t.waits.asked(resp)

		switch {
		// Turned away for a rate: nothing was done with the request.
		case limited:
		case !slices.Contains(t.statuses, resp.StatusCode) || !idempotent(req) && !refused(resp):
			return 0, false
		}
	}

	wait, obeyed := t.waits.before(retry, asked)
	if !obeyed {
		return 0, false
	}

	// A wait the context's deadline would cut is not begun, nor one that
	// ends as the deadline falls: the answer in hand is worth more than the
	// deadline's error at the end of it.
	if deadline, bounded := req.Context().Deadline(); bounded && time.Until(deadline) <= wait {
		return 0, false
	}

	// Nor one that ends past the time the request is sent again in.
	if t.within > 0 && t.within-time.Since(began) <= wait {
		return 0, false
	}

	return wait, true
}

// asked is how long resp asks to be left, zero when it does not say, and
// whether it turns the request away for a rate: its Retry-After, and what
// Limited says of it when that is longer.
func (w waits) asked(resp *http.Response) (time.Duration, bool) {
	asked, _ := After(resp.Header)

	if w.limited == nil {
		return asked, false
	}

	wait, limited := w.limited(resp)
	if !limited {
		return asked, false
	}

	return max(asked, wait), true
}

// before is the wait before the given retry, the first being 1, after an
// attempt whose answer asked to be left for asked, zero when none did: the
// longer of that and of the backoff. It is false when asked is longer than
// is obeyed.
func (w waits) before(retry int, asked time.Duration) (time.Duration, bool) {
	// The longest Duration is After's word for more than a Duration
	// holds, which is more than any bound, that one included.
	if asked > w.obeys || asked == math.MaxInt64 {
		return 0, false
	}

	// What was asked, and up to a quarter more: the clients a server sent
	// away together would otherwise come back together.
	const most = 1.25

	asked = between(float64(asked), most*float64(asked), w.obeys)

	return max(asked, w.backoff(retry)), true
}

// backoff is the backoff's wait before the given retry, the first being 1.
func (w waits) backoff(retry int) time.Duration {
	wait := min(w.first, w.longest)

	for range retry - 1 {
		// Compared before it is doubled: a wait near the largest duration
		// would double into a negative one.
		if wait >= w.longest/2 {
			wait = w.longest

			break
		}

		wait *= 2
	}

	const least, most = 0.75, 1.25

	return between(least*float64(wait), most*float64(wait), w.longest)
}

// between is a wait drawn evenly from low to high, or to longest when that is
// less. The bound comes before the draw: a draw cut at longest afterwards
// leaves every wait that was past it exactly on it.
func between(low, high float64, longest time.Duration) time.Duration {
	high = min(high, float64(longest))

	drawn := low + (high-low)*rand.Float64() // #nosec G404 -- a jitter, not a secret

	// Compared before it is converted: past the largest duration the
	// conversion is not defined.
	if drawn >= float64(longest) {
		return longest
	}

	return time.Duration(drawn)
}

func (*transport) log(req *http.Request, status int, err error, retry int, wait time.Duration) {
	cause := slog.Int("status", status)

	if err != nil {
		// net/http's client words its errors with the whole URL: what is
		// inside is the cause, and the record has the host already. Every
		// one of the chain: a client's error may hold another client's.
		for {
			worded, found := errors.AsType[*url.Error](err)
			if !found {
				break
			}

			err = worded.Err
		}

		cause = slog.Any("error", err)
	}

	slog.LogAttrs(req.Context(), slog.LevelDebug, "retrying an HTTP request",
		slog.String("method", req.Method),
		slog.String("host", req.URL.Host),
		slog.Int("retry", retry),
		slog.Duration("wait", wait),
		cause,
	)
}

// rewindable reports a request that can be sent a second time: its body is
// none, or has a GetBody, and it has no Trailer. A caller fills the Trailer
// while the body is read, and the transport under this one may go on reading
// the body, and then the map, after its RoundTrip has returned: two attempts
// would have the one map between them. A Trailer that declares nothing
// counts: net/http sends what the map holds when the body ends.
func rewindable(req *http.Request) bool {
	return req.Trailer == nil && (req.Body == nil || req.Body == http.NoBody || req.GetBody != nil)
}

// rewound is a copy of req to send again, with its body from the start. A
// RoundTripper leaves the caller's request as it is.
func rewound(req *http.Request) (*http.Request, error) {
	sent := req.WithContext(req.Context())

	if req.Body == nil || req.Body == http.NoBody {
		return sent, nil
	}

	body, err := req.GetBody()
	if err != nil {
		return nil, err //nolint:wrapcheck // the caller's own function, and its error is only logged
	}

	sent.Body = body

	return sent, nil
}

// idempotent reports a request that sent twice does what it does sent once:
// a method RFC 9110 section 9.2.2 defines as such, or a request that says so
// itself with an idempotency key. The key's presence is what counts, as in
// net/http: one with no value marks the request and sends no header.
func idempotent(req *http.Request) bool {
	switch req.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace,
		http.MethodPut, http.MethodDelete:
		return true
	default:
		_, key := req.Header["Idempotency-Key"]
		_, legacy := req.Header["X-Idempotency-Key"]

		return key || legacy
	}
}

// refused reports an answer taken for a server that did not act on the
// request, so that sending it again does it once whatever it is: a 429.
// That is the use servers that limit a rate make of it, and not a promise
// of RFC 6585. No other status is taken so: a 503 or a 504 may be a
// gateway's word on a request its server did act on.
func refused(resp *http.Response) bool {
	return resp.StatusCode == http.StatusTooManyRequests
}

// unsent reports an error that came before anything was sent: the connection
// could not be made, or its TLS handshake was cut short.
func unsent(err error) bool {
	if errors.Is(err, xhttp.ErrHandshakeInterrupted) {
		return true
	}

	// Every OpError of the chain: through a proxy the dial's error is
	// inside another, whose Op is "proxyconnect".
	for {
		opErr, ok := errors.AsType[*net.OpError](err)

		switch {
		case !ok:
			return false
		case opErr.Op == "dial":
			return true
		}

		err = opErr.Err
	}
}

// permanent reports an error no further attempt changes. A lookup that found
// no host is not one: a machine that cannot reach its resolver can be told
// so of any host.
func permanent(err error) bool {
	for _, refusal := range []error{
		xhttp.ErrOffline, xhttp.ErrCleartext, xhttp.ErrRedirect, xhttp.ErrHandshakeRefused,
		xhttp.ErrPinMismatch, xhttp.ErrAuthorityMismatch, xhttp.ErrWeakKey, xhttp.ErrIdentityRefused,
	} {
		if errors.Is(err, refusal) {
			return true
		}
	}

	_, untrusted := errors.AsType[*tls.CertificateVerificationError](err)

	return untrusted
}

// After is the wait a response asks for with its Retry-After header (RFC
// 9110 section 10.2.3: a number of seconds, or a date, which is counted
// from now), and whether it asks for one: a response with no such header,
// or with one that is neither form, asks for none. A date that has passed
// asks for no wait, and a number of seconds no Duration holds for the
// longest Duration.
//
// It is for a caller that says the wait and does not make it: an error
// that tells its own caller when the server would be asked again. The wait
// a transport of this package makes is [Options.Delay]'s.
func After(header http.Header) (wait time.Duration, asked bool) {
	value := header.Get("Retry-After")
	if value == "" {
		return 0, false
	}

	// Digits and nothing else: ParseInt alone also reads a sign.
	if !strings.ContainsFunc(value, func(char rune) bool { return char < '0' || char > '9' }) {
		// Compared in seconds: a number of them read from a header
		// overflows a duration. One too large for 64 bits is an error.
		seconds, err := strconv.ParseInt(value, 10, 64)
		if err != nil || seconds > int64(math.MaxInt64/time.Second) {
			return math.MaxInt64, true
		}

		return time.Duration(seconds) * time.Second, true
	}

	date, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}

	return max(time.Until(date), 0), true
}

// sleep waits, and returns why the context is done by the end of the wait,
// when it is.
func sleep(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case <-timer.C:
	case <-ctx.Done():
	}

	// Asked after the select, whichever case it took: of a wait and a
	// context that end together it takes either.
	return context.Cause(ctx) //nolint:wrapcheck // the context's own error, which the caller wraps
}

// interrupted is the error of a request whose context ended while it waited
// to be sent again: the context's, and what the attempt before had ended in.
func interrupted(stopped error, status int, err error) error {
	if err != nil {
		return fmt.Errorf("%w, waiting to retry after: %w", stopped, err)
	}

	return fmt.Errorf("%w, waiting to retry after a %d", stopped, status)
}
