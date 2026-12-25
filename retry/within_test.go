package retry_test

// The contract, from Options.Within's doc and the package's:
//   - Within, when it is named, is the time a request may be sent again in,
//     counted from the start of its own first attempt: a wait that would end as that
//     time passes, or after, is not begun, and the answer in hand comes
//     back, the response whatever its status or the error unchanged;
//   - it ends nothing that has begun: an attempt runs for as long as its
//     transport lets it, and one that began in time is not cut when the
//     time passes;
//   - a request whose attempts and waits all end in time has every retry;
//   - it is one more bound and replaces none: the context's deadline, the
//     Retries and MaxRetryAfter end a request as they do with no Within;
//   - zero is no bound, and a negative one is refused by NewTransport;
//     Options.Delay does not read it.
//
// The clock is testing/synctest's, so an attempt takes the time it is given
// and no other, and the times are exact.

import (
	"context"
	"io"
	"math"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/xhttp/retry"
)

// taking is base, each attempt of which lasts for the time given before it
// is answered.
func taking(base http.RoundTripper, each time.Duration) http.RoundTripper {
	return roundTripper(func(req *http.Request) (*http.Response, error) {
		time.Sleep(each)

		return base.RoundTrip(req)
	})
}

// leftFor is a 503 that asks to be left for ten seconds: under a MaxBackoff
// of ten seconds, a wait of that and no other.
func leftFor() answer {
	return answer{status: http.StatusServiceUnavailable, header: http.Header{"Retry-After": {"10"}}}
}

// TestAWaitThatEndsPastWithinIsNotBegun: each attempt is answered at once
// and each wait is ten seconds, so the attempts are sent at 0, 10, 20 s and
// so on, for as long as the wait before the next ends in time.
func TestAWaitThatEndsPastWithinIsNotBegun(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		within time.Duration
		sent   int
	}{
		"no Within":                          {0, 6},
		"an hour":                            {time.Hour, 6},
		"a second into the fourth wait":      {31 * time.Second, 4},
		"a nanosecond after the third wait":  {30*time.Second + 1, 4},
		"as the third wait would end":        {30 * time.Second, 3},
		"a nanosecond before it would":       {30*time.Second - 1, 3},
		"as the first wait would end":        {10 * time.Second, 1},
		"a nanosecond after the first wait":  {10*time.Second + 1, 2},
		"a nanosecond":                       {1, 1},
		"the longest time a Duration can be": {math.MaxInt64, 6},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				base := &scripted{script: failing(6, leftFor())}
				options := retry.Options{Retries: 5, MaxBackoff: 10 * time.Second, Within: test.within}

				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://server.test/", http.NoBody)
				if err != nil {
					t.Fatal(err)
				}

				began := time.Now()

				resp, err := retry.NewTransport(base, options).RoundTrip(req)
				if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("%v, %v; want the last attempt's 503", resp, err)
				}

				took := time.Since(began)

				content, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()

				if err != nil || string(content) != "the answer's body" {
					t.Errorf("the 503's body: %q, %v; want it whole", content, err)
				}

				// The last attempt is answered as it is sent, and no wait
				// follows it.
				if want := time.Duration(test.sent-1) * 10 * time.Second; len(base.attempts()) != test.sent ||
					took != want {
					t.Errorf("%d attempts in %v, want %d in %v", len(base.attempts()), took, test.sent, want)
				}
			})
		})
	}
}

// TestWithinEndsNoAttempt: an attempt that lasts a minute lasts its minute
// under a Within of thirty seconds, and is the last; its answer is what
// comes back. One that begins in time and ends past it is not cut either.
func TestWithinEndsNoAttempt(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		each   time.Duration
		within time.Duration
		sent   int
	}{
		"a minute each, and no Within":               {time.Minute, 0, 5},
		"a minute each, within thirty seconds":       {time.Minute, 30 * time.Second, 1},
		"a minute each, within a minute":             {time.Minute, time.Minute, 1},
		"twenty seconds each, within thirty":         {20 * time.Second, 30 * time.Second, 2},
		"twenty seconds each, within fifty":          {20 * time.Second, 50 * time.Second, 3},
		"answered at once, within thirty seconds":    {0, 30 * time.Second, 5},
		"a second each, within thirty seconds":       {time.Second, 30 * time.Second, 5},
		"a minute each, within a quarter of an hour": {time.Minute, 15 * time.Minute, 5},
	} {
		for kind, last := range map[string]answer{
			"an error": {err: errFlaky},
			"a 503":    {status: http.StatusServiceUnavailable},
		} {
			t.Run(name+", "+kind, func(t *testing.T) {
				t.Parallel()

				synctest.Test(t, func(t *testing.T) {
					base := &scripted{script: failing(5, last)}
					options := quick(4)
					options.Within = test.within

					began := time.Now()

					status, err := send(t, taking(base, test.each), options, http.MethodGet, nil)

					took := time.Since(began)

					switch {
					//nolint:err113,errorlint // the error itself is the contract, not one that wraps it
					case kind == "an error" && err != errFlaky:
						t.Errorf("%v, want the last attempt's own error", err)
					case kind == "a 503" && (err != nil || status != http.StatusServiceUnavailable):
						t.Errorf("%d, %v; want the last attempt's 503", status, err)
					}

					// Every attempt whole, and the waits between them, of
					// ten milliseconds at most each.
					least := time.Duration(test.sent) * test.each
					most := least + time.Duration(test.sent-1)*10*time.Millisecond

					if len(base.attempts()) != test.sent || took < least || took > most {
						t.Errorf("%d attempts in %v; want %d in %v to %v",
							len(base.attempts()), took, test.sent, least, most)
					}
				})
			})
		}
	}
}

// TestWithinLeavesARequestThatPassesItsRetries: two failures answered at
// once, then a 200, well inside the time.
func TestWithinLeavesARequestThatPassesItsRetries(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		for name, failure := range map[string]answer{
			"an error": {err: errFlaky},
			"a 502":    {status: http.StatusBadGateway},
		} {
			base := &scripted{script: failing(2, failure)}
			options := quick(4)
			options.Within = 30 * time.Second

			if status, err := send(t, base, options, http.MethodGet, nil); err != nil || status != http.StatusOK ||
				len(base.attempts()) != 3 {
				t.Errorf("after %s twice: %d, %v after %d attempts; want 200 after 3",
					name, status, err, len(base.attempts()))
			}
		}
	})
}

// TestWithinIsCountedFromEachRequestsFirstAttempt: a transport an hour old
// gives a request its whole time.
func TestWithinIsCountedFromEachRequestsFirstAttempt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var sent atomic.Int32

		base := roundTripper(func(req *http.Request) (*http.Response, error) {
			sent.Add(1)

			return (&scripted{script: failing(1, leftFor())}).RoundTrip(req)
		})
		options := retry.Options{Retries: 5, MaxBackoff: 10 * time.Second, Within: 31 * time.Second}
		transport := retry.NewTransport(base, options)

		for round := range 3 {
			before := sent.Load()

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://server.test/", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}

			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}

			_ = resp.Body.Close()

			if attempts := sent.Load() - before; attempts != 4 {
				t.Errorf("request %d of one transport: %d attempts, want 4", round+1, attempts)
			}

			time.Sleep(time.Hour)
		}
	})
}

// TestWithinReplacesNoOtherBound: the context's deadline ends a request
// that Within would not, and Within one the deadline would not.
func TestWithinReplacesNoOtherBound(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		within, deadline time.Duration
		retries, sent    int
	}{
		"a deadline sooner than Within": {time.Hour, 15 * time.Second, 5, 2},
		"Within sooner than a deadline": {15 * time.Second, time.Hour, 5, 2},
		"both, to the nanosecond":       {20 * time.Second, 20 * time.Second, 5, 2},
		"neither sooner than Retries":   {time.Hour, time.Hour, 2, 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), test.deadline)
				defer cancel()

				base := &scripted{script: failing(6, leftFor())}
				options := retry.Options{Retries: test.retries, MaxBackoff: 10 * time.Second, Within: test.within}

				status, err := send(
					t,
					base,
					options,
					http.MethodGet,
					func(req *http.Request) { *req = *req.WithContext(ctx) },
				)
				if err != nil || status != http.StatusServiceUnavailable || len(base.attempts()) != test.sent {
					t.Errorf("%d, %v after %d attempts; want the 503 after %d",
						status, err, len(base.attempts()), test.sent)
				}
			})
		})
	}
}

// TestALongerRetryAfterThanWithinLeavesIsNotWaited: a server that asks to
// be left for longer than the time has left is not asked again, though
// MaxRetryAfter would obey it.
func TestALongerRetryAfterThanWithinLeavesIsNotWaited(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		for within, sent := range map[time.Duration]int{
			0:                1 + 3,
			time.Hour:        1 + 3,
			45 * time.Second: 1,
		} {
			base := &scripted{script: failing(4, answer{
				status: http.StatusTooManyRequests,
				header: http.Header{"Retry-After": {"60"}},
			})}
			options := retry.Options{Retries: 3, MaxBackoff: time.Second, MaxRetryAfter: time.Minute, Within: within}

			status, err := send(t, base, options, http.MethodGet, nil)
			if err != nil || status != http.StatusTooManyRequests || len(base.attempts()) != sent {
				t.Errorf("within %v: %d, %v after %d attempts; want the 429 after %d",
					within, status, err, len(base.attempts()), sent)
			}
		}
	})
}
