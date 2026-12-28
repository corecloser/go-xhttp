package limit_test

// The contract, from limit's docs and from net/http's for what a
// RoundTripper owes its caller (https://pkg.go.dev/net/http#RoundTripper):
//   - Spaced gives its base the requests an interval apart at least, counted
//     from when the one before was given: an idle stretch buys no burst, a
//     request that goes late brings none closer, and one waits no longer
//     than what is left of the interval;
//   - Parallel carries its count of requests at once, no more and no fewer;
//     a request has its place until its response's body is read to its end,
//     fails a read, or is closed, or its context is done, and gives it back
//     once, whichever come; a body that is done leaves nothing on its
//     request's context (context.AfterFunc: "If ctx has a
//     AfterFunc(func()) func() bool method, AfterFunc will use it");
//   - a response with no body to read (to a HEAD, of length zero, with no
//     body or with http.NoBody) holds no place once it is back, nor does a
//     request the base failed, by an error or by a panic;
//   - a connection the server switched to another protocol holds no place,
//     and comes back as the base gave it, written to as well as read
//     (net/http, Response.Body: "the Body will also implement io.Writer");
//   - a body that holds a place is the base's own: its content, its errors;
//   - a request that waits gives up when its context is done, and one whose
//     context is done already does not wait: the error is the context's
//     cause, says what was not given, and is a timeout when a deadline ended
//     the wait (net/url, Error.Timeout; os.IsTimeout), the Timeout of an
//     http.Client included, which is counted from when the request was made
//     (net/http, Client.Timeout: "The Client cancels requests to the
//     underlying Transport as if the Request's Context ended"), the base
//     never sees the request,
//     its body is closed ("RoundTrip must always close the body, including
//     on errors"), and no turn and no place is lost to it;
//   - under retry's transport every attempt is spaced, and around it a place
//     is kept through the attempts and the waits between them;
//   - CloseIdleConnections reaches the base;
//   - zero is no limit and gives the base itself back; a nil base panics,
//     and so does a negative interval or count; no other value breaks one.
//
// The waits are on testing/synctest's clock, where they are exact and take
// no time, and where a request that waits is seen to wait.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/xhttp"
	"go.farcloser.world/xhttp/limit"
	"go.farcloser.world/xhttp/retry"
)

var (
	// errFlaky is the error of a stand-in that fails a request.
	errFlaky = errors.New("the stand-in failed")
	// errBroken is the error of a body that fails a read.
	errBroken = errors.New("the body broke")
	// errClose is the error of a body that fails its Close.
	errClose = errors.New("the body would not close")
	// errHadEnough is the cause a caller gives its context.
	errHadEnough = errors.New("the caller had enough")
)

// content is a body that gives its text, then ends with end, io.EOF when it
// names none, and counts its Closes.
type content struct {
	text     *strings.Reader
	end      error
	closeErr error
	closes   atomic.Int32
}

func text(of string) *content {
	return &content{text: strings.NewReader(of)}
}

func (c *content) Read(into []byte) (int, error) {
	read, err := c.text.Read(into)
	if err != nil && c.end != nil {
		return read, c.end
	}

	return read, err
}

func (c *content) Close() error {
	c.closes.Add(1)

	return c.closeErr
}

// stream is a body that is written to as well, as the one of a 101 is.
type stream struct {
	*content

	written strings.Builder
}

func (s *stream) Write(from []byte) (int, error) {
	return s.written.Write(from)
}

// answered is a response of this status, body and length.
func answered(status int, body io.ReadCloser, length int64) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: body, ContentLength: length}
}

// standIn is a transport that records when it was given each request, and
// answers as answer says: a 200 with a body of unknown length when it says
// nothing.
type standIn struct {
	answer func(req *http.Request, number int) (*http.Response, error)

	mu    sync.Mutex
	given []time.Time
	idle  int
}

func (s *standIn) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}

	s.mu.Lock()
	s.given = append(s.given, time.Now())
	number := len(s.given)
	s.mu.Unlock()

	if s.answer != nil {
		return s.answer(req, number)
	}

	return answered(http.StatusOK, text("content"), -1), nil
}

func (s *standIn) CloseIdleConnections() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.idle++
}

// count is how many requests the stand-in was given.
func (s *standIn) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.given)
}

// since is when the stand-in was given each request, counted from start.
func (s *standIn) since(start time.Time) []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()

	offsets := make([]time.Duration, 0, len(s.given))
	for _, at := range s.given {
		offsets = append(offsets, at.Sub(start))
	}

	return offsets
}

// roundTripper is a transport made of a function, with no
// CloseIdleConnections.
type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// result is what a request came back with.
type result struct {
	resp *http.Response
	err  error
}

// send carries a request of this method and body through transport.
func send(ctx context.Context, transport http.RoundTripper, method string, body io.Reader) result {
	req, err := http.NewRequestWithContext(ctx, method, "https://server.test/", body)
	if err != nil {
		panic(err)
	}

	resp, err := transport.RoundTrip(req) //nolint:bodyclose // the caller's to close, or to leave open

	return result{resp, err}
}

// ask sends a GET from a goroutine of its own, and gives what it came back
// with on done.
func ask(ctx context.Context, transport http.RoundTripper, done chan<- result) {
	go func() { done <- send(ctx, transport, http.MethodGet, http.NoBody) }()
}

// asked is a GET sent from a goroutine of its own.
func asked(ctx context.Context, transport http.RoundTripper) <-chan result {
	done := make(chan result, 1)

	ask(ctx, transport, done)

	return done
}

// closed takes a request that must have been answered, and closes its body.
func closed(t *testing.T, got result) {
	t.Helper()

	if got.err != nil {
		t.Fatalf("a request failed: %v", got.err)
	}

	_ = got.resp.Body.Close()
}

// carried is how many requests the stand-in has been given once every
// request that can go has gone.
func carried(stand *standIn) int {
	synctest.Wait()

	return stand.count()
}

// --- Spaced ---

// TestRequestsAreSpaced: requests made together are given to the base an
// interval apart, to the nanosecond, and the first at once.
func TestRequestsAreSpaced(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const requests = 5

		stand := &standIn{}
		transport := limit.Spaced(stand, time.Second)
		start := time.Now()
		done := make(chan result, requests)

		for range requests {
			ask(t.Context(), transport, done)
		}

		for range requests {
			closed(t, <-done)
		}

		want := []time.Duration{0, time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second}
		if got := stand.since(start); !slices.Equal(got, want) {
			t.Errorf("five requests made together were given at %v, want %v", got, want)
		}
	})
}

// TestTheIntervalIsFromTheRequestBefore: a request made within the interval
// waits for what is left of it; one made after it goes at once, and the next
// is an interval after that one, not after the time that had come. A long
// idle stretch buys two requests made together no burst.
func TestTheIntervalIsFromTheRequestBefore(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		stand := &standIn{}
		transport := limit.Spaced(stand, time.Second)
		start := time.Now()

		for _, at := range []time.Duration{
			0,                       // given at once
			300 * time.Millisecond,  // given at 1s
			2500 * time.Millisecond, // late by half an interval: given at once
			2600 * time.Millisecond, // given at 3.5s, not at 3s
		} {
			time.Sleep(time.Until(start.Add(at)))
			closed(t, send(t.Context(), transport, http.MethodGet, http.NoBody))
		}

		time.Sleep(time.Until(start.Add(time.Minute)))

		done := make(chan result, 2)

		ask(t.Context(), transport, done)
		ask(t.Context(), transport, done)
		closed(t, <-done)
		closed(t, <-done)

		want := []time.Duration{
			0, time.Second, 2500 * time.Millisecond, 3500 * time.Millisecond, time.Minute, time.Minute + time.Second,
		}
		if got := stand.since(start); !slices.Equal(got, want) {
			t.Errorf("the requests were given at %v, want %v", got, want)
		}
	})
}

// TestTheIntervalIsNotTheBasesAnswer: the interval is between the moments
// the base is given two requests, whatever it takes to answer them. A base
// that has answered none is given the next an interval after the last.
func TestTheIntervalIsNotTheBasesAnswer(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const requests = 3

		answer := make(chan struct{})
		stand := &standIn{answer: func(*http.Request, int) (*http.Response, error) {
			<-answer

			return answered(http.StatusOK, text("content"), -1), nil
		}}
		transport := limit.Spaced(stand, time.Second)
		start := time.Now()
		done := make(chan result, requests)

		for range requests {
			ask(t.Context(), transport, done)
		}

		time.Sleep(time.Minute)

		if got, want := stand.since(start), []time.Duration{0, time.Second, 2 * time.Second}; !slices.Equal(got, want) {
			t.Errorf("a base that answers none was given requests at %v, want %v", got, want)
		}

		close(answer)

		for range requests {
			closed(t, <-done)
		}
	})
}

// TestAWaitGivenUpKeepsNoTurn: requests that give up waiting, behind the one
// that has the turn or with the turn themselves, give up as their context
// ends and leave nothing behind them: the one that stays goes at the
// interval, not a turn after each of them. Each fails with its context's
// cause and was never the base's.
func TestAWaitGivenUpKeepsNoTurn(t *testing.T) {
	t.Parallel()

	for name, stayingFirst := range map[string]bool{
		"the one that stays has the turn": true,
		"one that gives up has the turn":  false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				const impatient = 5

				stand := &standIn{}
				transport := limit.Spaced(stand, time.Second)
				start := time.Now()

				closed(t, send(t.Context(), transport, http.MethodGet, http.NoBody))

				ctx, cancel := context.WithCancelCause(t.Context())
				gone := make(chan result, impatient)
				staying := make(chan result, 1)

				// The first to be made has the turn before the others are
				// made.
				if stayingFirst {
					ask(t.Context(), transport, staying)
					synctest.Wait()
				}

				for range impatient {
					ask(ctx, transport, gone)
				}

				if !stayingFirst {
					synctest.Wait()
					ask(t.Context(), transport, staying)
				}

				time.Sleep(400 * time.Millisecond)
				cancel(errHadEnough)

				for range impatient {
					got := <-gone
					if !errors.Is(got.err, errHadEnough) || !strings.Contains(got.err.Error(), "turn") {
						t.Errorf(
							"a wait that was given up = %v, %v; want the context's cause, and the turn named",
							got.resp,
							got.err,
						)
					}
				}

				if elapsed := time.Since(start); elapsed != 400*time.Millisecond {
					t.Errorf("the waits were given up after %s, want as their context ended", elapsed)
				}

				closed(t, <-staying)

				if got, want := stand.since(start), []time.Duration{0, time.Second}; !slices.Equal(got, want) {
					t.Errorf("the base was given requests at %v, want %v", got, want)
				}
			})
		})
	}
}

// --- Parallel ---

// TestParallelCarriesItsCount: of ten requests made together, the base has
// three at once, then one more each time a body is closed.
func TestParallelCarriesItsCount(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const (
			count    = 3
			requests = 10
		)

		stand := &standIn{}
		transport := limit.Parallel(stand, count)
		done := make(chan result, requests)

		for range requests {
			ask(t.Context(), transport, done)
		}

		for over := range requests {
			if got, want := carried(stand), min(count+over, requests); got != want {
				t.Fatalf("with %d requests over, the base had been given %d, want %d", over, got, want)
			}

			closed(t, <-done)
		}
	})
}

// TestAPlaceIsHeldToTheBodysEnd: a request keeps its place while its body is
// read, whatever length was announced, and gives it back when the body is
// read to its end, when a read fails, and when it is closed.
func TestAPlaceIsHeldToTheBodysEnd(t *testing.T) {
	t.Parallel()

	for name, ending := range map[string]struct {
		length int64
		end    error
		finish func(body io.ReadCloser) error
	}{
		"read to its end": {
			-1, nil, func(body io.ReadCloser) error { _, err := io.ReadAll(body); return err },
		},
		"read to its end, of a length announced": {
			7, nil, func(body io.ReadCloser) error { _, err := io.ReadAll(body); return err },
		},
		"a read that fails": {
			-1, errBroken, func(body io.ReadCloser) error {
				if _, err := io.ReadAll(body); !errors.Is(err, errBroken) {
					return fmt.Errorf("the read = %w, want the body's own error", err)
				}

				return nil
			},
		},
		"closed": {
			-1, nil, io.ReadCloser.Close,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				stand := &standIn{answer: func(*http.Request, int) (*http.Response, error) {
					body := text("content")
					body.end = ending.end

					return answered(http.StatusOK, body, ending.length), nil
				}}
				transport := limit.Parallel(stand, 1)

				first := send(t.Context(), transport, http.MethodGet, http.NoBody)
				if first.err != nil {
					t.Fatal(first.err)
				}

				second := asked(t.Context(), transport)

				if got := carried(stand); got != 1 {
					t.Fatalf("with the body unread, the base had been given %d requests, want 1", got)
				}

				if _, err := first.resp.Body.Read(make([]byte, 1)); err != nil {
					t.Fatal(err)
				}

				if got := carried(stand); got != 1 {
					t.Fatalf("with the body read in part, the base had been given %d requests, want 1", got)
				}

				if err := ending.finish(first.resp.Body); err != nil {
					t.Fatal(err)
				}

				if got := carried(stand); got != 2 {
					t.Fatalf("with the body done, the base had been given %d requests, want 2", got)
				}

				closed(t, <-second)
			})
		})
	}
}

// slow is a body whose Close takes a second.
type slow struct {
	*content
}

func (s *slow) Close() error {
	time.Sleep(time.Second)

	return s.content.Close()
}

// TestAPlaceIsFreeOnceTheBodyIsClosed: a body's place is the next request's
// when its Close is over, not when it begins: the body has let go of
// nothing until then.
func TestAPlaceIsFreeOnceTheBodyIsClosed(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		stand := &standIn{answer: func(*http.Request, int) (*http.Response, error) {
			return answered(http.StatusOK, &slow{text("content")}, -1), nil
		}}
		transport := limit.Parallel(stand, 1)

		first := send(t.Context(), transport, http.MethodGet, http.NoBody)
		start := time.Now()
		next := asked(t.Context(), transport)

		closed(t, first)
		closed(t, <-next)

		if got, want := stand.since(start), []time.Duration{0, time.Second}; !slices.Equal(got, want) {
			t.Errorf(
				"the base was given requests at %v, want the second when the first's Close was over, at %v",
				got,
				want,
			)
		}
	})
}

// TestNoBodyHoldsNoPlace: a response with no body to read, and a request the
// base failed, hold no place once they are back: with one place and nothing
// read or closed, the next request is carried. What the base gave comes back
// as it gave it.
func TestNoBodyHoldsNoPlace(t *testing.T) {
	t.Parallel()

	unread := text("content")

	for name, bodiless := range map[string]struct {
		method string
		// answers is whether the base gives a response, of this body and
		// length.
		answers bool
		body    io.ReadCloser
		length  int64
		err     error
	}{
		"a HEAD":                            {http.MethodHead, true, unread, 7, nil},
		"a length of zero":                  {http.MethodGet, true, unread, 0, nil},
		"no body":                           {http.MethodGet, true, nil, -1, nil},
		"http.NoBody":                       {http.MethodGet, true, http.NoBody, -1, nil},
		"an error":                          {http.MethodGet, false, nil, 0, errFlaky},
		"neither a response nor an error":   {http.MethodGet, false, nil, 0, nil},
		"a response and an error, together": {http.MethodGet, true, unread, -1, errFlaky},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var given *http.Response

				if bodiless.answers {
					//nolint:bodyclose // left open: the test is of that
					given = answered(http.StatusOK, bodiless.body, bodiless.length)
				}

				stand := &standIn{answer: func(_ *http.Request, number int) (*http.Response, error) {
					if number == 1 {
						return given, bodiless.err
					}

					return answered(http.StatusOK, text("content"), -1), nil
				}}
				transport := limit.Parallel(stand, 1)

				got := send(t.Context(), transport, bodiless.method, http.NoBody)

				//nolint:err113,errorlint // the error itself is the contract, not one that wraps it
				if got.resp != given || got.err != bodiless.err {
					t.Errorf("the request = %v, %v; want what the base gave", got.resp, got.err)
				}

				if given != nil && got.resp.Body != bodiless.body {
					t.Errorf("the body is %T, want the base's own", got.resp.Body)
				}

				next := asked(t.Context(), transport)

				if carried := carried(stand); carried != 2 {
					t.Fatalf("the base had been given %d requests, want 2: the place was not given back", carried)
				}

				closed(t, <-next)
			})
		})
	}
}

// TestABaseThatPanicsHoldsNoPlace: a panic of the base is the caller's to
// see, and the place it had is the next request's.
func TestABaseThatPanicsHoldsNoPlace(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		stand := &standIn{answer: func(_ *http.Request, number int) (*http.Response, error) {
			if number == 1 {
				panic(errFlaky)
			}

			return answered(http.StatusOK, text("content"), -1), nil
		}}
		transport := limit.Parallel(stand, 1)

		func() {
			defer func() {
				//nolint:err113,errorlint // the panic's own value, as the base raised it
				if raised := recover(); raised != errFlaky {
					t.Errorf("the panic = %v, want the base's own", raised)
				}
			}()

			send(t.Context(), transport, http.MethodGet, http.NoBody)
		}()

		next := asked(t.Context(), transport)

		if got := carried(stand); got != 2 {
			t.Fatalf("the base had been given %d requests, want 2: the place was not given back", got)
		}

		closed(t, <-next)
	})
}

// TestAPlaceIsGivenBackOnce: a body that ends twice, by its end then a
// Close, by two Closes, by a read that fails then a Close, or by a read and
// a Close at once, gives back one place: of two more requests, one is
// carried while another body is still open.
func TestAPlaceIsGivenBackOnce(t *testing.T) {
	t.Parallel()

	for name, ended := range map[string]struct {
		end    error
		finish func(body io.ReadCloser)
	}{
		"its end, then a Close": {nil, func(body io.ReadCloser) {
			_, _ = io.ReadAll(body)
			_ = body.Close()
		}},
		"its end, read twice": {nil, func(body io.ReadCloser) {
			_, _ = io.ReadAll(body)
			_, _ = io.ReadAll(body)
		}},
		"two Closes": {nil, func(body io.ReadCloser) {
			_ = body.Close()
			_ = body.Close()
		}},
		"a read that fails, then a Close": {errBroken, func(body io.ReadCloser) {
			_, _ = io.ReadAll(body)
			_ = body.Close()
		}},
		"a read and a Close at once": {nil, func(body io.ReadCloser) {
			var both sync.WaitGroup

			both.Go(func() { _, _ = io.ReadAll(body) })
			both.Go(func() { _ = body.Close() })
			both.Wait()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				stand := &standIn{answer: func(*http.Request, int) (*http.Response, error) {
					body := text("content")
					body.end = ended.end

					return answered(http.StatusOK, body, -1), nil
				}}
				transport := limit.Parallel(stand, 2)

				ending := send(t.Context(), transport, http.MethodGet, http.NoBody)
				open := send(t.Context(), transport, http.MethodGet, http.NoBody)

				if ending.err != nil || open.err != nil {
					t.Fatal(ending.err, open.err)
				}

				ended.finish(ending.resp.Body)

				done := make(chan result, 2)

				ask(t.Context(), transport, done)
				ask(t.Context(), transport, done)

				if got := carried(stand); got != 3 {
					t.Errorf("the base had been given %d requests, want 3: one place was given back", got)
				}

				closed(t, open)
				closed(t, <-done)
				closed(t, <-done)
			})
		})
	}
}

// TestAPlaceEndsWithItsContext: a body that is neither read nor closed
// gives its place back when its request's context is done, once: a Close
// after that gives back no other.
func TestAPlaceEndsWithItsContext(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		stand := &standIn{}
		transport := limit.Parallel(stand, 2)

		ctx, cancel := context.WithCancel(t.Context())

		dropped := send(ctx, transport, http.MethodGet, http.NoBody)
		open := send(t.Context(), transport, http.MethodGet, http.NoBody)

		if dropped.err != nil || open.err != nil {
			t.Fatal(dropped.err, open.err)
		}

		done := make(chan result, 2)

		ask(t.Context(), transport, done)
		ask(t.Context(), transport, done)

		if got := carried(stand); got != 2 {
			t.Fatalf("with both bodies open, the base had been given %d requests, want 2", got)
		}

		cancel()

		if got := carried(stand); got != 3 {
			t.Fatalf("with one context done, the base had been given %d requests, want 3", got)
		}

		closed(t, dropped)

		if got := carried(stand); got != 3 {
			t.Fatalf("with its body closed after that, the base had been given %d requests, want 3 still", got)
		}

		closed(t, open)
		closed(t, <-done)
		closed(t, <-done)
	})
}

// counting is a context of its own making that counts what waits for its
// end, as context.AfterFunc lets one.
type counting struct {
	done chan struct{}

	mu      sync.Mutex
	waiting map[int]func()
	next    int
}

func (*counting) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *counting) Done() <-chan struct{}     { return c.done }
func (*counting) Value(any) any               { return nil }

func (c *counting) Err() error {
	select {
	case <-c.done:
		return context.Canceled
	default:
		return nil
	}
}

func (c *counting) AfterFunc(run func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := c.next
	c.next++
	c.waiting[key] = run

	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()

		_, there := c.waiting[key]
		delete(c.waiting, key)

		return there
	}
}

func (c *counting) waits() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return len(c.waiting)
}

// TestABodyThatEndsLeavesItsContext: a context that outlives its requests
// keeps nothing of a body that is done, however it ended, nor of a response
// that held no place; and of one that is open, what gives its place back.
func TestABodyThatEndsLeavesItsContext(t *testing.T) {
	t.Parallel()

	for name, ended := range map[string]struct {
		end    error
		finish func(body io.ReadCloser)
	}{
		"read to its end":   {nil, func(body io.ReadCloser) { _, _ = io.ReadAll(body) }},
		"a read that fails": {errBroken, func(body io.ReadCloser) { _, _ = io.ReadAll(body) }},
		"closed":            {nil, func(body io.ReadCloser) { _ = body.Close() }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			lasting := &counting{done: make(chan struct{}), waiting: map[int]func(){}}
			stand := &standIn{answer: func(req *http.Request, _ int) (*http.Response, error) {
				if req.Method == http.MethodHead {
					return answered(http.StatusOK, http.NoBody, 7), nil
				}

				body := text("content")
				body.end = ended.end

				return answered(http.StatusOK, body, -1), nil
			}}
			transport := limit.Parallel(stand, 1)

			if got := send(lasting, transport, http.MethodHead, http.NoBody); got.err != nil || lasting.waits() != 0 {
				t.Fatalf(
					"a response that holds no place: %v, and %d wait for its context's end, want none",
					got.err,
					lasting.waits(),
				)
			}

			got := send(lasting, transport, http.MethodGet, http.NoBody)
			if got.err != nil {
				t.Fatal(got.err)
			}

			if lasting.waits() != 1 {
				t.Errorf("with the body open, %d wait for its context's end, want its place", lasting.waits())
			}

			ended.finish(got.resp.Body)

			if lasting.waits() != 0 {
				t.Errorf("with the body done, %d wait for its context's end, want none", lasting.waits())
			}
		})
	}
}

// TestTheBodyIsTheBases: what is read is the body's content, and the errors
// of its reads and of its Close are its own, unchanged.
func TestTheBodyIsTheBases(t *testing.T) {
	t.Parallel()

	body := text("content")
	body.end = errBroken
	body.closeErr = errClose

	stand := &standIn{answer: func(*http.Request, int) (*http.Response, error) {
		return answered(http.StatusOK, body, -1), nil
	}}

	got := send(t.Context(), limit.Parallel(stand, 1), http.MethodGet, http.NoBody)
	if got.err != nil {
		t.Fatal(got.err)
	}

	read, err := io.ReadAll(got.resp.Body)

	//nolint:err113,errorlint // the error itself is the contract, not one that wraps it
	if string(read) != "content" || err != errBroken {
		t.Errorf("the body read as %q, %v; want its content and its own error", read, err)
	}

	//nolint:err113,errorlint // the error itself is the contract, not one that wraps it
	if err := got.resp.Body.Close(); err != errClose || body.closes.Load() != 1 {
		t.Errorf("Close = %v after %d Closes of the body, want its own error and one", err, body.closes.Load())
	}
}

// TestASwitchedConnectionHoldsNoPlace: a body that is written to as well is
// the caller's connection: it comes back as the base gave it, and with it
// open and unread the next request is carried.
func TestASwitchedConnectionHoldsNoPlace(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		connection := &stream{content: text("from the server")}

		stand := &standIn{answer: func(_ *http.Request, number int) (*http.Response, error) {
			if number == 1 {
				return answered(http.StatusSwitchingProtocols, connection, -1), nil
			}

			return answered(http.StatusOK, text("content"), -1), nil
		}}
		transport := limit.Parallel(stand, 1)

		switched := send(t.Context(), transport, http.MethodGet, http.NoBody)
		if switched.err != nil {
			t.Fatal(switched.err)
		}

		if switched.resp.Body != io.ReadCloser(connection) {
			t.Fatalf("the body of a switched connection is %T, want the base's own", switched.resp.Body)
		}

		next := asked(t.Context(), transport)

		if got := carried(stand); got != 2 {
			t.Fatalf("with the connection open, the base had been given %d requests, want 2", got)
		}

		closed(t, switched)
		closed(t, <-next)
	})
}

// TestOverARealSwitch: over xhttp's transport and a server that switches
// protocols, the connection is written to and read through the limit, and
// with it open the one place carries another request.
func TestOverARealSwitch(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Upgrade") == "" {
			return
		}

		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)

			return
		}

		defer func() { _ = conn.Close() }()

		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_, _ = io.Copy(conn, buffered)
	}))
	t.Cleanup(server.Close)

	client := xhttp.NewClient(xhttp.Config{Cleartext: true})
	t.Cleanup(client.CloseIdleConnections)

	client.Transport = limit.Parallel(client.Transport, 1)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "echo")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	connection, switched := resp.Body.(io.ReadWriter)
	if !switched || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf(
			"the switch was answered %d with a %T, want a 101 and a connection to write to",
			resp.StatusCode,
			resp.Body,
		)
	}

	echoed := make([]byte, len("said"))

	if _, err = io.WriteString(connection, "said"); err != nil {
		t.Fatal(err)
	}

	if _, err = io.ReadFull(connection, echoed); err != nil || string(echoed) != "said" {
		t.Fatalf("the connection echoed %q, %v", echoed, err)
	}

	// The one place is free: the context is the bound of a request that
	// would wait for it.
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	again, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	other, err := client.Do(again)
	if err != nil {
		t.Fatalf("with the connection open, another request: %v", err)
	}

	_ = other.Body.Close()
}

// TestAWaitForAPlaceIsGivenUp: a request that gives up waiting for a place
// fails with its context's cause, was never the base's, and takes no place
// with it: there is still one, and only one.
func TestAWaitForAPlaceIsGivenUp(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		stand := &standIn{}
		transport := limit.Parallel(stand, 1)

		holding := send(t.Context(), transport, http.MethodGet, http.NoBody)

		ctx, cancel := context.WithCancelCause(t.Context())
		waiting := asked(ctx, transport)

		synctest.Wait()
		cancel(errHadEnough)

		got := <-waiting
		if !errors.Is(got.err, errHadEnough) || !strings.Contains(got.err.Error(), "place") {
			t.Errorf(
				"a wait that was given up = %v, %v; want the context's cause, and the place named",
				got.resp,
				got.err,
			)
		}

		done := make(chan result, 2)

		ask(t.Context(), transport, done)
		ask(t.Context(), transport, done)

		if got := carried(stand); got != 1 {
			t.Errorf("with the place held, the base had been given %d requests, want 1", got)
		}

		closed(t, holding)

		if got := carried(stand); got != 2 {
			t.Errorf("with the place given back, the base had been given %d requests, want 2", got)
		}

		closed(t, <-done)
		closed(t, <-done)
	})
}

// --- Both ---

// closing is a request body that counts its Closes.
type closing struct {
	io.Reader

	closes atomic.Int32
}

func (c *closing) Close() error {
	c.closes.Add(1)

	return nil
}

// TestADoneContextIsNotCarried: a request whose context is done is not
// given to the base, though its turn has come and a place is free, and it
// takes neither: its body is closed, once, and the next request goes at
// once. A hundred times, since which of a free place and a done context a
// request sees first is chance.
func TestADoneContextIsNotCarried(t *testing.T) {
	t.Parallel()

	for name, limited := range map[string]func(base http.RoundTripper) http.RoundTripper{
		"Spaced":   func(base http.RoundTripper) http.RoundTripper { return limit.Spaced(base, time.Second) },
		"Parallel": func(base http.RoundTripper) http.RoundTripper { return limit.Parallel(base, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				done, cancel := context.WithCancelCause(t.Context())
				cancel(errHadEnough)

				for range 100 {
					stand := &standIn{}
					transport := limited(stand)
					body := &closing{Reader: strings.NewReader("content")}
					start := time.Now()

					got := send(done, transport, http.MethodPost, body)
					if !errors.Is(got.err, errHadEnough) || got.resp != nil {
						t.Fatalf("under a context that is done = %v, %v; want its cause", got.resp, got.err)
					}

					if body.closes.Load() != 1 {
						t.Fatalf(
							"the body of a request that was not sent was closed %d times, want once",
							body.closes.Load(),
						)
					}

					closed(t, send(t.Context(), transport, http.MethodGet, http.NoBody))

					if got, want := stand.since(start), []time.Duration{0}; !slices.Equal(got, want) {
						t.Fatalf("the base was given requests at %v, want the second alone, at once", got)
					}
				}
			})
		})
	}
}

// TestADeadlineThatEndsAWaitIsATimeout: through an http.Client, a wait that
// its context's deadline ended is a timeout, to the client's error and to
// os.IsTimeout, whatever cause the deadline was given; one that a cancel
// ended is not. Both are the context's cause.
func TestADeadlineThatEndsAWaitIsATimeout(t *testing.T) {
	t.Parallel()

	for name, limited := range map[string]func(base http.RoundTripper) http.RoundTripper{
		"Spaced":   func(base http.RoundTripper) http.RoundTripper { return limit.Spaced(base, time.Hour) },
		"Parallel": func(base http.RoundTripper) http.RoundTripper { return limit.Parallel(base, 1) },
	} {
		for ending, ended := range map[string]struct {
			within  func(ctx context.Context) (context.Context, context.CancelFunc)
			cause   error
			timeout bool
		}{
			"a deadline": {
				func(ctx context.Context) (context.Context, context.CancelFunc) {
					return context.WithTimeout(ctx, time.Second)
				},
				context.DeadlineExceeded, true,
			},
			"a deadline with a cause": {
				func(ctx context.Context) (context.Context, context.CancelFunc) {
					return context.WithTimeoutCause(ctx, time.Second, errHadEnough)
				},
				errHadEnough, true,
			},
			"a cancel": {
				func(ctx context.Context) (context.Context, context.CancelFunc) {
					ctx, cancel := context.WithCancel(ctx)

					time.AfterFunc(time.Second, cancel)

					return ctx, cancel
				},
				context.Canceled, false,
			},
		} {
			t.Run(name+", "+ending, func(t *testing.T) {
				t.Parallel()

				synctest.Test(t, func(t *testing.T) {
					client := &http.Client{Transport: limited(&standIn{})}

					// The turn, and the place, are taken: the next waits.
					holding := send(t.Context(), client.Transport, http.MethodGet, http.NoBody)

					ctx, cancel := ended.within(t.Context())
					defer cancel()

					req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://server.test/", http.NoBody)
					if err != nil {
						t.Fatal(err)
					}

					resp, err := client.Do(req)
					if resp != nil {
						_ = resp.Body.Close()
					}

					refused, found := errors.AsType[*url.Error](err)
					if !found || !errors.Is(err, ended.cause) {
						t.Fatalf("the wait ended in %v, want the client's error of the context's cause", err)
					}

					if refused.Timeout() != ended.timeout || os.IsTimeout(err) != ended.timeout {
						t.Errorf("%v: a timeout to the client %t and to os.IsTimeout %t, want %t",
							err, refused.Timeout(), os.IsTimeout(err), ended.timeout)
					}

					closed(t, holding)
				})
			})
		}
	}
}

// TestAClientsTimeoutEndsAWait: the Timeout of an http.Client counts the
// wait: a request that waits for its turn, or for a place, fails when that
// time is up, counted from when it was made, as a timeout, and the base is
// never given it.
func TestAClientsTimeoutEndsAWait(t *testing.T) {
	t.Parallel()

	for name, limited := range map[string]func(base http.RoundTripper) http.RoundTripper{
		"Spaced":   func(base http.RoundTripper) http.RoundTripper { return limit.Spaced(base, time.Hour) },
		"Parallel": func(base http.RoundTripper) http.RoundTripper { return limit.Parallel(base, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				stand := &standIn{}
				client := &http.Client{Transport: limited(stand), Timeout: time.Minute}

				// The turn, and the place, are taken: the next waits.
				holding := send(t.Context(), client.Transport, http.MethodGet, http.NoBody)

				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://server.test/", http.NoBody)
				if err != nil {
					t.Fatal(err)
				}

				start := time.Now()

				resp, err := client.Do(req)
				if resp != nil {
					_ = resp.Body.Close()
				}

				refused, found := errors.AsType[*url.Error](err)
				if !found || !refused.Timeout() || !os.IsTimeout(err) || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("the wait ended in %v, want the client's timeout", err)
				}

				if waited := time.Since(start); waited != client.Timeout {
					t.Errorf("the wait ended after %v, under a client that gives a request %v", waited, client.Timeout)
				}

				if given := stand.count(); given != 1 {
					t.Errorf("the base was given %d requests, want the one that holds the turn, or the place", given)
				}

				closed(t, holding)
			})
		})
	}
}

// TestEveryAttemptIsSpaced: under the retries, a retry is given to the base
// an interval after the attempt before it, though the retries do not wait.
func TestEveryAttemptIsSpaced(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		stand := &standIn{answer: func(_ *http.Request, number int) (*http.Response, error) {
			if number < 3 {
				return answered(http.StatusServiceUnavailable, text("later"), -1), nil
			}

			return answered(http.StatusOK, text("content"), -1), nil
		}}
		transport := retry.NewTransport(
			limit.Spaced(stand, time.Second),
			retry.Options{Retries: 2, Backoff: time.Nanosecond, MaxBackoff: time.Nanosecond},
		)
		start := time.Now()

		closed(t, send(t.Context(), transport, http.MethodGet, http.NoBody))

		if got, want := stand.since(start), []time.Duration{0, time.Second, 2 * time.Second}; !slices.Equal(got, want) {
			t.Errorf("the attempts were given at %v, want %v", got, want)
		}
	})
}

// TestAPlaceIsKeptThroughTheRetries: around the retries, a request that is
// being sent again has its place still, through the wait and the retry, and
// until the body of its last answer is closed.
func TestAPlaceIsKeptThroughTheRetries(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		stand := &standIn{answer: func(_ *http.Request, number int) (*http.Response, error) {
			if number == 1 {
				return answered(http.StatusServiceUnavailable, text("later"), -1), nil
			}

			return answered(http.StatusOK, text("content"), -1), nil
		}}
		transport := limit.Parallel(
			retry.NewTransport(stand, retry.Options{Retries: 1, Backoff: time.Second, MaxBackoff: time.Second}),
			1,
		)

		retried := asked(t.Context(), transport)

		if got := carried(stand); got != 1 {
			t.Fatalf("before the retry, the base had been given %d requests, want 1", got)
		}

		next := asked(t.Context(), transport)

		if got := carried(stand); got != 1 {
			t.Fatalf("during the wait, the base had been given %d requests, want 1", got)
		}

		answer := <-retried

		if got := carried(stand); got != 2 {
			t.Fatalf("with the retry answered and its body open, the base had been given %d requests, want 2", got)
		}

		closed(t, answer)

		if got := carried(stand); got != 3 {
			t.Fatalf("with the body closed, the base had been given %d requests, want 3", got)
		}

		closed(t, <-next)
	})
}

// peak counts what is in at once, and the most there was.
type peak struct {
	mu   sync.Mutex
	in   int
	most int
}

func (p *peak) enter() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.in++
	p.most = max(p.most, p.in)
}

func (p *peak) leave() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.in--
}

func (p *peak) highest() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.most
}

// tallied is a transport that counts the bodies it gave that are not closed
// yet.
type tallied struct {
	standIn

	open peak
}

// counted is a body of a tallied transport.
type counted struct {
	io.Reader

	open *peak
}

func (c *counted) Close() error {
	c.open.leave()

	return nil
}

func (s *tallied) RoundTrip(req *http.Request) (*http.Response, error) {
	if _, err := s.standIn.RoundTrip(req); err != nil {
		return nil, err
	}

	s.open.enter()

	return answered(http.StatusOK, &counted{Reader: strings.NewReader("content"), open: &s.open}, -1), nil
}

// TestTheLimitsHoldWhateverComes: three hundred requests through both
// limits, made at different times, some under a deadline that falls before
// their turn, their bodies kept for different times. No two are given to the
// base closer than the interval, no more bodies are open than there are
// places, each request is carried or fails with its deadline, and when all
// are over every place is free, and no more.
func TestTheLimitsHoldWhateverComes(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const (
			requests = 300
			count    = 4
			interval = 10 * time.Millisecond
		)

		stand := &tallied{}
		transport := limit.Parallel(limit.Spaced(stand, interval), count)
		start := time.Now()

		var (
			all     sync.WaitGroup
			refused atomic.Int32
		)

		for number := range requests {
			all.Go(func() {
				time.Sleep(time.Duration(number%17) * time.Millisecond)

				ctx := t.Context()

				if number%3 == 0 {
					var cancel context.CancelFunc

					ctx, cancel = context.WithTimeout(ctx, time.Duration(number%50)*time.Millisecond)
					defer cancel()
				}

				got := send(ctx, transport, http.MethodGet, http.NoBody)
				if got.err != nil {
					if !errors.Is(got.err, context.DeadlineExceeded) {
						t.Errorf("request %d: %v, want its deadline", number, got.err)
					}

					refused.Add(1)

					return
				}

				// Up to twelve intervals: more bodies would be open than
				// there are places, were the places not held. A body under
				// a deadline is closed at once: its place ends with its
				// context, and what is counted here is the bodies.
				if number%3 != 0 {
					time.Sleep(time.Duration(number%7) * 2 * interval)
				}

				_ = got.resp.Body.Close()
			})
		}

		all.Wait()

		given := stand.since(start)

		for index := 1; index < len(given); index++ {
			if apart := given[index] - given[index-1]; apart < interval {
				t.Fatalf("two requests were given %s apart, want %s at least", apart, interval)
			}
		}

		if len(given)+int(refused.Load()) != requests || refused.Load() == 0 || len(given) == 0 {
			t.Errorf("%d requests were carried and %d refused, want %d in all and some of each",
				len(given), refused.Load(), requests)
		}

		if most := stand.open.highest(); most > count {
			t.Errorf("%d bodies were open at once, want %d at most", most, count)
		}

		// Every place is free, and no more than there were.
		done := make(chan result, count+1)

		for range count + 1 {
			ask(t.Context(), transport, done)
		}

		time.Sleep(time.Minute)

		if got := carried(&stand.standIn) - len(given); got != count {
			t.Errorf("when all was over the base was given %d requests more, want %d", got, count)
		}

		for range count + 1 {
			closed(t, <-done)
		}
	})
}

// TestOverARealClient: the stack of the package's documentation, over
// xhttp's transport and a server, carries its count of responses at once
// while their bodies are still coming, and no more.
func TestOverARealClient(t *testing.T) {
	t.Parallel()

	const (
		count    = 2
		requests = 8
	)

	var handling peak

	arrived := make(chan struct{}, requests)
	finish := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		handling.enter()
		defer handling.leave()

		// The header and a part of the body go now: the client has its
		// response while the rest is still to come.
		_, _ = io.WriteString(w, "a part")
		_ = http.NewResponseController(w).Flush()

		arrived <- struct{}{}

		<-finish

		_, _ = io.WriteString(w, ", and the rest")
	}))
	t.Cleanup(server.Close)

	client := xhttp.NewClient(xhttp.Config{Cleartext: true})
	t.Cleanup(client.CloseIdleConnections)

	transport := limit.Spaced(client.Transport, time.Millisecond)
	transport = retry.NewTransport(transport, retry.Options{Retries: 3})
	client.Transport = limit.Parallel(transport, count)

	var all sync.WaitGroup

	for range requests {
		all.Go(func() {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
			if err != nil {
				t.Error(err)

				return
			}

			resp, err := client.Do(req)
			if err != nil {
				t.Error(err)

				return
			}

			defer func() { _ = resp.Body.Close() }()

			if read, err := io.ReadAll(resp.Body); err != nil || string(read) != "a part, and the rest" {
				t.Errorf("the body read as %q, %v", read, err)
			}
		})
	}

	for range count {
		<-arrived
	}

	// Time for a request that should not be carried to be: a limit that
	// holds is not failed by it, however busy the machine.
	time.Sleep(100 * time.Millisecond)

	close(finish)
	all.Wait()

	if most := handling.highest(); most != count {
		t.Errorf("the server had %d requests at once, want %d", most, count)
	}
}

// --- What they are given ---

// TestCloseIdleConnectionsReachesTheBase: through both limits, and over a
// base that has none to close.
func TestCloseIdleConnectionsReachesTheBase(t *testing.T) {
	t.Parallel()

	type closer interface{ CloseIdleConnections() }

	stand := &standIn{}

	limit.Parallel(limit.Spaced(stand, time.Second), 1).(closer).CloseIdleConnections()

	if stand.idle != 1 {
		t.Errorf("the base's idle connections were closed %d times, want once", stand.idle)
	}

	none := roundTripper(func(*http.Request) (*http.Response, error) { return nil, errFlaky })

	limit.Parallel(limit.Spaced(none, time.Second), 1).(closer).CloseIdleConnections()
}

// TestZeroIsNoLimit: the base itself comes back, and nothing is between it
// and its caller.
func TestZeroIsNoLimit(t *testing.T) {
	t.Parallel()

	stand := &standIn{}

	if got := limit.Spaced(stand, 0); got != http.RoundTripper(stand) {
		t.Errorf("Spaced with no interval = %T, want the base itself", got)
	}

	if got := limit.Parallel(stand, 0); got != http.RoundTripper(stand) {
		t.Errorf("Parallel with no count = %T, want the base itself", got)
	}
}

// TestWhatHasNoMeaningPanics: a nil base, whatever the limit, and a limit
// below zero.
func TestWhatHasNoMeaningPanics(t *testing.T) {
	t.Parallel()

	stand := &standIn{}

	for name, made := range map[string]func(){
		"Spaced, no base":             func() { limit.Spaced(nil, time.Second) },
		"Spaced, no base, no limit":   func() { limit.Spaced(nil, 0) },
		"Spaced, a negative interval": func() { limit.Spaced(stand, -1) },
		"Spaced, the least interval":  func() { limit.Spaced(stand, math.MinInt64) },
		"Parallel, no base":           func() { limit.Parallel(nil, 1) },
		"Parallel, no base, no limit": func() { limit.Parallel(nil, 0) },
		"Parallel, a negative count":  func() { limit.Parallel(stand, -1) },
		"Parallel, the least count":   func() { limit.Parallel(stand, math.MinInt) },
	} {
		func() {
			defer func() {
				if raised, worded := recover().(string); !worded || !strings.HasPrefix(raised, "limit: ") {
					t.Errorf("%s: panicked with %v, want the package's own words", name, raised)
				}
			}()

			made()
		}()
	}
}

// TestNoOtherValueBreaksALimit: the least and the greatest interval and
// count carry a request; after the greatest interval the next request waits
// until its context ends, as it would for any other.
func TestNoOtherValueBreaksALimit(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		for name, transport := range map[string]http.RoundTripper{
			"an interval of a nanosecond": limit.Spaced(&standIn{}, time.Nanosecond),
			"the greatest interval":       limit.Spaced(&standIn{}, math.MaxInt64),
			"a count of one":              limit.Parallel(&standIn{}, 1),
			"the greatest count":          limit.Parallel(&standIn{}, math.MaxInt),
		} {
			got := send(t.Context(), transport, http.MethodGet, http.NoBody)
			if got.err != nil {
				t.Fatalf("%s: %v", name, got.err)
			}

			_ = got.resp.Body.Close()
		}

		forever := limit.Spaced(&standIn{}, math.MaxInt64)

		closed(t, send(t.Context(), forever, http.MethodGet, http.NoBody))

		ctx, cancel := context.WithTimeout(t.Context(), 24*time.Hour)
		defer cancel()

		if got := send(ctx, forever, http.MethodGet, http.NoBody); !errors.Is(got.err, context.DeadlineExceeded) {
			t.Errorf("after the greatest interval = %v, %v; want the context's deadline", got.resp, got.err)
		}
	})
}
