package resume

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.farcloser.world/xhttp/retry"
)

// Options is what varies between resuming transports. The zero value
// carries nothing on.
type Options struct {
	// Retries is how many times at most the rest of one response's body
	// is asked for. Zero gives every response as its base gave it.
	Retries int
	// Backoff is the wait before the first of them. Zero is half a second.
	Backoff time.Duration
	// MaxBackoff is the longest wait. Zero is 30 seconds.
	MaxBackoff time.Duration
}

// NewTransport returns a transport that carries each request through base,
// and a body that fails on from where it failed, as the package doc says.
// Its CloseIdleConnections forwards to base. It panics on a nil base, and
// on Options with a negative field: a count or a wait below zero has no
// meaning to give.
func NewTransport(base http.RoundTripper, options Options) http.RoundTripper {
	if base == nil {
		panic("resume: NewTransport needs a transport to carry the requests")
	}

	if options.Retries < 0 || options.Backoff < 0 || options.MaxBackoff < 0 {
		panic(fmt.Sprintf("resume: NewTransport needs Options with no negative field, and was given %+v", options))
	}

	return &transport{
		base:    base,
		retries: options.Retries,
		waits:   retry.Options{Backoff: options.Backoff, MaxBackoff: options.MaxBackoff},
	}
}

type transport struct {
	base    http.RoundTripper
	retries int
	// waits draws the wait before each request for the rest.
	waits retry.Options
}

// RoundTrip implements http.RoundTripper.
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || t.retries == 0 {
		return resp, err //nolint:wrapcheck // the base's own answer, unchanged
	}

	validator, carried := resumable(req, resp)
	if !carried {
		return resp, nil
	}

	// The requests for the rest end when the caller's does, and when the
	// body is over.
	ctx, cancel := context.WithCancel(req.Context())

	resp.Body = &body{
		transport: t,
		// A copy: the caller's request is the caller's again once the body
		// is closed, which a Read in flight outlasts.
		req:       req.Clone(ctx),
		caller:    req.Context(),
		validator: validator,
		ctx:       ctx,
		cancel:    cancel,
		current:   &once{ReadCloser: resp.Body},
		// A length net/http does not know is below zero.
		total: resp.ContentLength,
		until: resp.ContentLength,
	}

	return resp, nil
}

// CloseIdleConnections forwards to base.
func (t *transport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// resumable reports a response whose body can be carried on, and the
// validator that says the content is still the same.
func resumable(req *http.Request, resp *http.Response) (string, bool) {
	if req.Method != "" && req.Method != http.MethodGet ||
		req.Body != nil && req.Body != http.NoBody ||
		// A request for the rest is the caller's with two headers more, and
		// its record names the host of its URL.
		req.URL == nil || req.Header == nil {
		return "", false
	}

	// A caller that asks for a range reads a part, and the bytes of a part
	// are not counted from the content's first.
	if _, ranged := req.Header["Range"]; ranged {
		return "", false
	}

	if _, conditional := req.Header["If-Range"]; conditional {
		return "", false
	}

	if resp == nil || resp.Body == nil || resp.StatusCode != http.StatusOK ||
		// What is read is then not what the server sent: a range counts
		// the bytes of the content as it is encoded.
		resp.Uncompressed ||
		// A trailer comes at the end of the body that is read, and the
		// response has the map of the first.
		len(resp.Trailer) != 0 ||
		strings.EqualFold(resp.Header.Get("Accept-Ranges"), "none") {
		return "", false
	}

	return validator(resp.Header)
}

// validator is the strong validator of a response, for If-Range: its ETag
// when that is not weak, or its Last-Modified when it has no ETag and its
// Date is a second later at least, which is when RFC 9110 section 8.8.2.2
// lets a client take the date for strong.
func validator(header http.Header) (string, bool) {
	if tag := header.Get("ETag"); tag != "" {
		// A weak tag is no validator for a range, and with a tag of any
		// kind a date may not be sent in its place (section 13.1.5).
		return tag, strongTag(tag)
	}

	stamp := header.Get("Last-Modified")

	modified, err := http.ParseTime(stamp)
	if err != nil {
		return "", false
	}

	date, err := http.ParseTime(header.Get("Date"))
	if err != nil || date.Before(modified.Add(time.Second)) {
		return "", false
	}

	// As the server wrote it: it compares the date it is given with its
	// own, exactly.
	return stamp, true
}

// strongTag reports an entity tag that is not weak: one in double quotes,
// with no W/ before them.
func strongTag(tag string) bool {
	const quotes = 2

	return len(tag) >= quotes && tag[0] == '"' && tag[len(tag)-1] == '"'
}

// body is the body of a response that is carried on: the base's own, and
// after a read that failed the body of the request for the rest.
type body struct {
	transport *transport
	// req is the body's own copy of the caller's request, and caller that
	// request's context.
	req       *http.Request
	caller    context.Context //nolint:containedctx // a body outlives the call that made it
	validator string
	// ctx is the context of the requests for the rest: the caller's,
	// cancelled when the body is over, since a body read to its end is
	// not always closed.
	ctx    context.Context //nolint:containedctx // a body outlives the call that made it
	cancel context.CancelFunc

	// mutex guards current and closed, which Close may use during a Read.
	mutex   sync.Mutex
	current io.ReadCloser
	closed  bool

	// The rest is Read's alone. total is the content's length, and until
	// where the body in place ends, which for a rest is the end of the
	// range it names: each below zero while it is not known. reached is
	// the byte reached, asked the requests for the rest made so far, and
	// over what every read gets of a body that is over, io.EOF or the
	// error it failed with.
	total, until int64
	reached      int64
	asked        int
	over         error
}

// Read implements io.Reader.
func (b *body) Read(into []byte) (int, error) {
	if b.over != nil {
		return 0, b.over
	}

	for {
		read, err := b.take(into)
		b.reached += int64(read)

		// Every byte of the content: its end, whatever the body in place
		// goes on to say.
		whole := b.reached == b.total

		// The end is the next read's when this one has bytes: the body in
		// place may take its time to say its own, and they are not kept
		// for it.
		if err == nil && (read > 0 || !whole) {
			return read, nil
		}

		//nolint:errorlint // io.Reader: the end is io.EOF itself, and an error that wraps it is a failure
		ended := err == io.EOF

		switch {
		// With no length to hold it to, a body ends where it says.
		case whole, ended && b.total < 0:
			b.over = io.EOF

			// Closed here and not left to the caller: a body read to the
			// end and not closed keeps what its base gives back at a
			// body's end, a connection or a place, when it has yet to say
			// its own.
			b.shut()
		case ended:
			b.over = b.carryOn(io.ErrUnexpectedEOF)
		default:
			b.over = b.carryOn(err)
		}

		if b.over != nil {
			b.cancel()

			return read, b.over
		}

		if read > 0 {
			return read, nil
		}
	}
}

// Close implements io.Closer. It ends a Read that waits, or asks for the
// rest.
func (b *body) Close() error {
	b.mutex.Lock()
	b.closed = true
	current := b.current
	b.mutex.Unlock()

	b.cancel()

	return current.Close() //nolint:wrapcheck // the base's own, unchanged
}

// take reads from the body in place, and no further than where it ends:
// what a server sends past the range it named, or past the content's
// length, is not the content's.
func (b *body) take(into []byte) (int, error) {
	b.mutex.Lock()
	current := b.current
	b.mutex.Unlock()

	if b.until < 0 {
		return current.Read(into) //nolint:wrapcheck // the base's own, unchanged
	}

	left := b.until - b.reached
	if left == 0 && len(into) > 0 {
		// One read more, of no byte: a body that has given all it named
		// says its end to it, and its base has the connection back whole.
		// It takes nothing of what a body goes on to send, which is not
		// the content's and has no bound, and it waits as any read does
		// for a body that says nothing yet.
		_, _ = current.Read(into[:0])

		return 0, io.EOF
	}

	return current.Read(into[:min(int64(len(into)), left)]) //nolint:wrapcheck // the base's own, unchanged
}

// shut closes the body in place: the one whose rest is asked for, and the
// one read to the content's end.
func (b *body) shut() {
	b.mutex.Lock()
	current := b.current
	b.mutex.Unlock()

	_ = current.Close()
}

// carryOn puts the body of the rest in place of the one whose read failed
// with cause, and returns nil; or returns the error the read fails with,
// when there is no carrying on.
func (b *body) carryOn(cause error) error {
	// What the last request for the rest failed with, of this read's.
	var last error

	for b.asked < b.transport.retries {
		// Nothing more is asked for a body that was closed, or whose
		// caller's context is done: the read's error is then that.
		if b.ctx.Err() != nil {
			return cause
		}

		b.asked++

		wait, _ := b.transport.waits.Delay(b.asked, nil)

		slog.LogAttrs(b.ctx, slog.LevelDebug, "resuming an HTTP response's body",
			b.said(slog.Int("retry", b.asked), slog.Duration("wait", wait), slog.Any("error", cause))...)

		// Before the wait and the request, not once the rest is there: a
		// base that carries so many requests at once, or has so many
		// connections for a host, would have the request for the rest wait
		// for what the body in place holds.
		b.shut()

		if stopped := sleep(b.ctx, wait); stopped != nil {
			// Closed by the caller, who is owed nothing more than the
			// read's own error.
			if b.caller.Err() == nil {
				return cause
			}

			return fmt.Errorf("%w, waiting to resume after: %w", stopped, cause)
		}

		resp, err := b.transport.base.RoundTrip(b.rest())
		if err != nil {
			// An attempt that failed has no answer, whatever its base
			// gave with the error.
			release(resp)

			slog.LogAttrs(b.ctx, slog.LevelDebug, "a request for the rest of an HTTP response's body failed",
				b.said(slog.Any("error", err))...)

			last = err

			continue
		}

		until, total, rest := b.continues(resp)
		if !rest {
			slog.LogAttrs(b.ctx, slog.LevelDebug, "an HTTP response's body is not carried on",
				b.said(slog.Int("status", resp.StatusCode))...)

			release(resp)

			return b.gaveUp(
				cause,
				"the last of which was answered "+strconv.Itoa(resp.StatusCode)+", which is not the rest",
			)
		}

		if !b.replace(resp.Body) {
			release(resp)

			return cause
		}

		b.until, b.total = until, total

		return nil
	}

	if last != nil {
		return b.gaveUp(cause, "the last of which failed: "+last.Error())
	}

	return b.gaveUp(cause, "and no more are made")
}

// gaveUp is the error of a read whose rest was asked for and did not come:
// cause, with how many requests were made for the rest and what became of
// the last. It wraps cause alone: the error of a request for the rest is
// another exchange's, and is text here. A body that was closed, or whose
// context is done, has cause and no more: its last request may have failed
// of that.
func (b *body) gaveUp(cause error, how string) error {
	if b.ctx.Err() != nil {
		return cause
	}

	return fmt.Errorf("%w; requests for the rest: %d, %s", cause, b.asked, how)
}

// said is what every record of the body says, the method, the host and the
// byte reached, and what one record says more.
func (b *body) said(more ...slog.Attr) []slog.Attr {
	return append([]slog.Attr{
		slog.String("method", http.MethodGet),
		slog.String("host", b.req.URL.Host),
		slog.Int64("offset", b.reached),
	}, more...)
}

// rest is the request for what is past the byte reached, if the content is
// still what the validator names.
func (b *body) rest() *http.Request {
	sent := b.req.Clone(b.ctx)
	sent.Header.Set("Range", "bytes="+strconv.FormatInt(b.reached, 10)+"-")
	sent.Header.Set("If-Range", b.validator)

	return sent
}

// replace puts next in place of the body that failed, which is closed
// already. It is false, and next is not taken, when the body was closed
// meanwhile.
func (b *body) replace(next io.ReadCloser) bool {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	if b.closed {
		return false
	}

	b.current = &once{ReadCloser: next}

	return true
}

// once is a body in place, which the read that is done with it closes and
// the caller's Close after it: the base's own is closed once, and each is
// given what that said.
type once struct {
	io.ReadCloser

	closing sync.Once
	err     error
}

func (o *once) Close() error {
	o.closing.Do(func() { o.err = o.ReadCloser.Close() })

	return o.err
}

// continues reports a response that is the rest of the content from the
// byte reached, with where its range ends and the content's length: a 206
// of a range that starts there and fits the length, and that names the
// validator the range was asked on.
func (b *body) continues(resp *http.Response) (until, total int64, rest bool) {
	if resp == nil || resp.Body == nil || resp.StatusCode != http.StatusPartialContent || resp.Uncompressed {
		return 0, 0, false
	}

	// "bytes 500-999/1000", or "bytes 500-999/*" (RFC 9110, section 14.4),
	// the unit in any case (section 14.1). The length holds the fold to
	// ASCII: "byteſ" folds to it too, and is longer.
	unit, span, found := strings.Cut(resp.Header.Get("Content-Range"), " ")
	if !found || len(unit) != len("bytes") || !strings.EqualFold(unit, "bytes") {
		return 0, 0, false
	}

	positions, complete, found := strings.Cut(span, "/")
	if !found {
		return 0, 0, false
	}

	start, end, found := strings.Cut(positions, "-")
	if !found {
		return 0, 0, false
	}

	first, firstOK := number(start)
	last, lastOK := number(end)

	if !firstOK || !lastOK || first != b.reached || last < first {
		return 0, 0, false
	}

	// The length is the first answer's, and one that gave none takes the
	// length this one names.
	total = b.total

	if complete != "*" {
		named, ok := number(complete)
		if !ok || total >= 0 && named != total {
			return 0, 0, false
		}

		total = named
	}

	// Which a length still unknown, below zero, never is: a content of no
	// known length has no end to be read to.
	if last >= total {
		return 0, 0, false
	}

	// A server that serves the range and ignores If-Range would splice
	// two contents: the rest must name what it was asked on. A 206 that
	// names nothing is refused too, the date included, which a server may
	// leave out of one (RFC 9110, section 15.3.7): nothing else tells such
	// a rest from a splice.
	named := "Last-Modified"
	if strongTag(b.validator) {
		named = "ETag"
	}

	return last + 1, total, resp.Header.Get(named) == b.validator
}

// number is a position or a length of a Content-Range: digits and nothing
// else, which ParseInt alone does not hold it to, since it reads a sign.
func number(digits string) (int64, bool) {
	if digits == "" || strings.ContainsFunc(digits, func(char rune) bool { return char < '0' || char > '9' }) {
		return 0, false
	}

	parsed, err := strconv.ParseInt(digits, 10, 64)

	return parsed, err == nil
}

// release gives up a response, if there is one.
func release(resp *http.Response) {
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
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
