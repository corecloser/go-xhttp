package retry_test

// The contract, from Options.Limited's doc and the package's:
//   - Limited is asked of an answer a request could be sent again for: one
//     of a request that can be sent twice, while a retry is left and the
//     context is not done. It is not asked of an attempt that failed, of
//     the last attempt's answer, nor of anything when there is no retry;
//   - an answer it reports is sent again for, whatever its status, one of
//     Statuses or not, and whatever its method, Retries times at most; one
//     it does not report is Statuses' to settle, as with no Limited;
//   - the wait is the longer of the backoff, of the Retry-After and of what
//     Limited says, the last two drawn to a quarter more and MaxRetryAfter
//     at most; a wait of zero or less is the backoff's; one longer than
//     MaxRetryAfter is not made, and the answer comes back, as when the
//     context's deadline falls no later than the wait would end;
//   - Limited has the answer before anything is read of it, and the answer
//     that comes back is the one it was given, with the body it left;
//   - Options.Delay asks it of the response it is given, and of none when
//     it is given none.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/xhttp/retry"
)

// turnedAway is an answer's refusal for a rate: its limited is a Limited
// that reports a 403, and a 429 that says so with a header of its own,
// and asks to be left for wait. It counts its calls when it has where to.
type turnedAway struct {
	wait  time.Duration
	calls *atomic.Int32
}

func (a turnedAway) limited(resp *http.Response) (time.Duration, bool) {
	if a.calls != nil {
		a.calls.Add(1)
	}

	return a.wait, resp.StatusCode == http.StatusForbidden || resp.Header.Get("X-Spent") != ""
}

// TestAnAnswerLimitedReportsIsSentAgainFor: whatever the status and the
// method, Retries times at most, and the last answer is what comes back.
func TestAnAnswerLimitedReportsIsSentAgainFor(t *testing.T) {
	t.Parallel()

	refusal := answer{status: http.StatusForbidden}

	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodPut, "PROPFIND"} {
		options := quick(3)
		options.Limited = turnedAway{}.limited

		base := &scripted{script: failing(2, refusal)}

		status, err := send(t, base, options, method, nil)
		if err != nil || status != http.StatusOK || len(base.attempts()) != 3 {
			t.Errorf("a %s turned away twice: %d, %v after %d attempts; want 200 after 3",
				method, status, err, len(base.attempts()))
		}

		base = &scripted{script: failing(9, refusal)}

		status, err = send(t, base, options, method, nil)
		if err != nil || status != http.StatusForbidden || len(base.attempts()) != 4 {
			t.Errorf("a %s turned away every time: %d, %v after %d attempts; want the 403 after 4",
				method, status, err, len(base.attempts()))
		}

		// A status the statuses name, with nothing else named.
		options.Statuses = []int{http.StatusForbidden}
		base = &scripted{script: failing(2, refusal)}

		status, err = send(t, base, options, method, nil)
		if err != nil || status != http.StatusOK || len(base.attempts()) != 3 {
			t.Errorf("a %s turned away twice with a status that is named: %d, %v after %d attempts; want 200 after 3",
				method, status, err, len(base.attempts()))
		}
	}
}

// TestAnAnswerLimitedDoesNotReportIsTheStatusesToSettle: with a Limited
// that says no, every request is sent as often as with none.
func TestAnAnswerLimitedDoesNotReportIsTheStatusesToSettle(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		method string
		status int
		want   int
	}{
		"a GET answered 404":  {http.MethodGet, http.StatusNotFound, 1},
		"a GET answered 401":  {http.MethodGet, http.StatusUnauthorized, 1},
		"a GET answered 503":  {http.MethodGet, http.StatusServiceUnavailable, 3},
		"a POST answered 503": {http.MethodPost, http.StatusServiceUnavailable, 1},
		"a POST answered 429": {http.MethodPost, http.StatusTooManyRequests, 3},
		"a POST answered 500": {http.MethodPost, http.StatusInternalServerError, 1},
		"a GET answered 200":  {http.MethodGet, http.StatusOK, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, limited := range []func(*http.Response) (time.Duration, bool){nil, turnedAway{wait: time.Hour}.limited} {
				options := quick(2)
				options.Limited = limited

				base := &scripted{script: failing(9, answer{status: test.status})}

				status, err := send(t, base, options, test.method, nil)
				if err != nil || status != test.status || len(base.attempts()) != test.want {
					t.Errorf("with a Limited: %t: %d, %v after %d attempts; want the %d after %d",
						limited != nil, status, err, len(base.attempts()), test.status, test.want)
				}
			}
		})
	}

	// A 403 with no Limited is an answer, to a GET as to any.
	base := &scripted{script: failing(9, answer{status: http.StatusForbidden})}

	status, err := send(t, base, quick(2), http.MethodGet, nil)
	if err != nil || status != http.StatusForbidden || len(base.attempts()) != 1 {
		t.Errorf("a 403 with no Limited: %d, %v after %d attempts; want the 403 after 1",
			status, err, len(base.attempts()))
	}
}

// TestLimitedIsAskedOfWhatCouldBeSentAgainFor: once of each answer while a
// retry is left, and of nothing else.
func TestLimitedIsAskedOfWhatCouldBeSentAgainFor(t *testing.T) {
	t.Parallel()

	refusal := answer{status: http.StatusForbidden}
	stream := func(req *http.Request) { req.Body = io.NopCloser(strings.NewReader("content")) }
	trailer := func(req *http.Request) { req.Trailer = http.Header{} }

	for name, test := range map[string]struct {
		retries int
		script  []answer
		edit    func(*http.Request)
		asked   int32
		sent    int
	}{
		"no retry":                        {0, failing(9, refusal), nil, 0, 1},
		"two retries, turned away always": {2, failing(9, refusal), nil, 2, 3},
		"two retries, turned away once":   {2, failing(1, refusal), nil, 2, 2},
		"two retries, answered 200":       {2, nil, nil, 1, 1},
		"an attempt that failed":          {2, []answer{{err: errFlaky}, refusal}, nil, 1, 3},
		"a body that is a stream":         {2, failing(9, refusal), stream, 0, 1},
		"a request with a trailer":        {2, failing(9, refusal), trailer, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32

			options := quick(test.retries)
			options.Limited = turnedAway{calls: &calls}.limited

			base := &scripted{script: test.script}

			if _, err := send(t, base, options, http.MethodGet, test.edit); err != nil {
				t.Fatal(err)
			}

			if calls.Load() != test.asked || len(base.attempts()) != test.sent {
				t.Errorf("Limited was asked %d times of %d attempts, want %d of %d",
					calls.Load(), len(base.attempts()), test.asked, test.sent)
			}
		})
	}

	// A context that is done: the answer in hand, of which nothing is asked.
	var calls atomic.Int32

	options := quick(2)
	options.Limited = turnedAway{calls: &calls}.limited

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	base := &scripted{script: failing(9, refusal)}

	status, err := send(t, base, options, http.MethodGet, func(req *http.Request) { *req = *req.WithContext(ctx) })
	if err != nil || status != http.StatusForbidden || calls.Load() != 0 || len(base.attempts()) != 1 {
		t.Errorf(
			"a context that is done: %d, %v, Limited asked %d times of %d attempts; want the 403, unasked, after 1",
			status,
			err,
			calls.Load(),
			len(base.attempts()),
		)
	}
}

// TestLimitedIsNotAskedOfAnAnswerGivenWithAnError: an attempt that failed
// has no answer, whatever its base gave with the error.
func TestLimitedIsNotAskedOfAnAnswerGivenWithAnError(t *testing.T) {
	t.Parallel()

	var calls, sent atomic.Int32

	options := quick(2)
	options.Limited = turnedAway{calls: &calls}.limited

	base := roundTripper(func(req *http.Request) (*http.Response, error) {
		sent.Add(1)

		return &http.Response{
			StatusCode: http.StatusForbidden, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader("")), Request: req,
		}, errFlaky
	})

	if _, err := send(t, base, options, http.MethodGet, nil); !errors.Is(err, errFlaky) {
		t.Errorf("err = %v, want the base's", err)
	}

	if calls.Load() != 0 || sent.Load() != 3 {
		t.Errorf("Limited was asked %d times of %d attempts that failed, want 0 of 3", calls.Load(), sent.Load())
	}
}

// TestTheWaitLimitedSaysIsWaited: to a quarter more, the longer of it, of
// the Retry-After and of the backoff, and MaxRetryAfter at most.
func TestTheWaitLimitedSaysIsWaited(t *testing.T) {
	t.Parallel()

	const rounds = 300

	refusal := func(after string) []answer {
		header := http.Header{}
		if after != "" {
			header.Set("Retry-After", after)
		}

		return []answer{{status: http.StatusForbidden, header: header}}
	}

	options := func(wait time.Duration) retry.Options {
		return retry.Options{
			Retries: 1, Backoff: 40 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
			MaxRetryAfter: 10 * time.Second, Limited: turnedAway{wait: wait}.limited,
		}
	}

	for name, test := range map[string]struct {
		wait        time.Duration
		after       string
		least, most time.Duration
	}{
		"four seconds":                      {4 * time.Second, "", 4 * time.Second, 5 * time.Second},
		"nine seconds, cut at the bound":    {9 * time.Second, "", 9 * time.Second, 10 * time.Second},
		"longer than the Retry-After":       {4 * time.Second, "2", 4 * time.Second, 5 * time.Second},
		"shorter than the Retry-After":      {2 * time.Second, "4", 4 * time.Second, 5 * time.Second},
		"shorter than the backoff":          {time.Millisecond, "", 30 * time.Millisecond, 50 * time.Millisecond},
		"none said":                         {0, "", 30 * time.Millisecond, 50 * time.Millisecond},
		"less than none":                    {-time.Hour, "", 30 * time.Millisecond, 50 * time.Millisecond},
		"none said, and a Retry-After":      {0, "4", 4 * time.Second, 5 * time.Second},
		"less than none, and a Retry-After": {-time.Hour, "4", 4 * time.Second, 5 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			waited := clocked(t, rounds, options(test.wait), refusal(test.after))
			drawn(t, "the transport's", before(t, waited, 1), test.least, test.most)

			resp := &http.Response{StatusCode: http.StatusForbidden, Header: refusal(test.after)[0].header}
			drawn(t, "Delay's", delays(t, options(test.wait), 1, resp), test.least, test.most)
		})
	}
}

// TestAWaitLongerThanIsObeyedIsNotMade: the answer comes back, with what
// Limited was given of it, and Delay says the wait is not obeyed.
func TestAWaitLongerThanIsObeyedIsNotMade(t *testing.T) {
	t.Parallel()

	for name, wait := range map[string]time.Duration{
		"a second past MaxRetryAfter": 11 * time.Second,
		"an hour":                     time.Hour,
		"the longest there is":        math.MaxInt64,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			options := retry.Options{
				Retries:       3,
				Backoff:       time.Millisecond,
				MaxRetryAfter: 10 * time.Second,
				Limited:       turnedAway{wait: wait}.limited,
			}

			base := &scripted{script: failing(9, answer{status: http.StatusForbidden})}

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://server.test/", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}

			resp, err := retry.NewTransport(base, options).RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}

			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode != http.StatusForbidden || len(base.attempts()) != 1 {
				t.Errorf("a %d after %d attempts; want the 403 after 1", resp.StatusCode, len(base.attempts()))
			}

			if base.bodies[0].closed.Load() || base.bodies[0].reads.Load() != 0 {
				t.Error("the answer that comes back was closed or read by the transport")
			}

			if _, obeyed := options.Delay(1, &http.Response{StatusCode: http.StatusForbidden}); obeyed {
				t.Error("Delay obeys the wait")
			}
		})
	}

	// MaxRetryAfter itself is obeyed.
	options := retry.Options{
		Backoff:       time.Millisecond,
		MaxRetryAfter: 10 * time.Second,
		Limited:       turnedAway{wait: 10 * time.Second}.limited,
	}

	if wait, obeyed := options.Delay(
		1,
		&http.Response{StatusCode: http.StatusForbidden},
	); !obeyed ||
		wait != 10*time.Second {
		t.Errorf("Delay of a wait that is MaxRetryAfter: %v, %t; want it, obeyed", wait, obeyed)
	}
}

// TestAWaitTheDeadlineWouldCutIsNotBegun: of Limited's as of any.
func TestAWaitTheDeadlineWouldCutIsNotBegun(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		options := retry.Options{
			Retries:       3,
			Backoff:       time.Millisecond,
			MaxRetryAfter: time.Minute,
			Limited:       turnedAway{wait: 20 * time.Second}.limited,
		}

		for name, test := range map[string]struct {
			within time.Duration
			sent   int
			status int
		}{
			"a deadline before the wait ends": {15 * time.Second, 1, http.StatusForbidden},
			"a deadline after it":             {30 * time.Second, 2, http.StatusOK},
		} {
			ctx, cancel := context.WithTimeout(t.Context(), test.within)

			base := &scripted{script: failing(1, answer{status: http.StatusForbidden})}

			status, err := send(
				t,
				base,
				options,
				http.MethodGet,
				func(req *http.Request) { *req = *req.WithContext(ctx) },
			)
			if err != nil || status != test.status || len(base.attempts()) != test.sent {
				t.Errorf("%s: %d, %v after %d attempts; want %d after %d",
					name, status, err, len(base.attempts()), test.status, test.sent)
			}

			cancel()
		}
	})
}

// TestACancelDuringLimitedsWaitEndsIt: the error is the context's, and
// names the status the wait was for.
func TestACancelDuringLimitedsWaitEndsIt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		options := retry.Options{
			Retries:       3,
			Backoff:       time.Millisecond,
			MaxRetryAfter: time.Minute,
			Limited:       turnedAway{wait: 20 * time.Second}.limited,
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		time.AfterFunc(5*time.Second, cancel)

		base := &scripted{script: failing(9, answer{status: http.StatusForbidden})}
		began := time.Now()

		_, err := send(t, base, options, http.MethodPost, func(req *http.Request) { *req = *req.WithContext(ctx) })
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "403") {
			t.Errorf("err = %v, want the context's, naming the 403", err)
		}

		if waited := time.Since(began); waited != 5*time.Second || len(base.attempts()) != 1 {
			t.Errorf("ended after %v and %d attempts, want 5s and 1", waited, len(base.attempts()))
		}

		if !base.bodies[0].closed.Load() {
			t.Error("the answer given up on was not closed")
		}
	})
}

// TestLimitedHasTheAnswerBeforeItIsRead: what it reads of the body is
// there to read, and the body it leaves is the caller's.
func TestLimitedHasTheAnswerBeforeItIsRead(t *testing.T) {
	t.Parallel()

	var seen []string

	options := quick(1)
	options.Limited = func(resp *http.Response) (time.Duration, bool) {
		content, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Errorf("reading the answer's body: %v", err)
		}

		seen = append(seen, string(content))

		resp.Body = struct {
			io.Reader
			io.Closer
		}{bytes.NewReader(content), resp.Body}

		// Told by the body: the second answer is not one.
		return 0, len(seen) == 1
	}

	transport := retry.NewTransport(roundTripper(func(req *http.Request) (*http.Response, error) {
		content := "turned away"
		if len(seen) > 0 {
			content = "refused for good"
		}

		return &http.Response{
			StatusCode: http.StatusForbidden, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(content)), Request: req,
		}, nil
	}), options)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://server.test/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	content, err := io.ReadAll(resp.Body)
	if err != nil || string(content) != "refused for good" {
		t.Errorf("the caller reads %q, %v; want the last answer's body whole", content, err)
	}

	// The second answer is the last attempt's, of which nothing is asked.
	if len(seen) != 1 || seen[0] != "turned away" {
		t.Errorf("Limited read %q, want the first answer's body and no other", seen)
	}
}

// TestDelayAsksLimitedOfTheResponseItIsGiven: of none when given none, and
// of one Limited does not report the wait is the Retry-After's.
func TestDelayAsksLimitedOfTheResponseItIsGiven(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	options := retry.Options{
		Backoff: 40 * time.Millisecond, MaxBackoff: 100 * time.Millisecond, MaxRetryAfter: time.Minute,
		Limited: turnedAway{wait: 8 * time.Second, calls: &calls}.limited,
	}

	drawn(t, "no response", delays(t, options, 1, nil), 30*time.Millisecond, 50*time.Millisecond)

	if calls.Load() != 0 {
		t.Errorf("Limited was asked %d times of no response", calls.Load())
	}

	drawn(
		t,
		"a response Limited reports by its header",
		delays(
			t,
			options,
			1,
			&http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"X-Spent": {"1"}}},
		),
		8*time.Second,
		10*time.Second,
	)

	drawn(t, "a response Limited does not report",
		delays(t, options, 1, &http.Response{StatusCode: http.StatusServiceUnavailable, Header: asking("4")}),
		4*time.Second, 5*time.Second)

	drawn(t, "a response Limited does not report, which asks nothing",
		delays(t, options, 1, &http.Response{StatusCode: http.StatusServiceUnavailable}),
		30*time.Millisecond, 50*time.Millisecond)
}
