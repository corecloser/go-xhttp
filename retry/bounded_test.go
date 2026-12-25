package retry_test

// The walk within the bound: every method of RFC 9110 and one outside it,
// with and without each idempotency key, against a status and an error;
// every status from 100 to 599; every form of Retry-After, at MaxBackoff and
// one second past it, and at a MaxRetryAfter above MaxBackoff and below; the
// wait before each of the first retries. The waits are on testing/synctest's
// clock, where they are exact and take no time.

import (
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/xhttp/retry"
)

// TestMethods: an idempotent method is sent again after a 503 and after an
// error; any other is sent once, unless it carries an idempotency key.
func TestMethods(t *testing.T) {
	t.Parallel()

	// A request with no method is a GET (net/http, Request.Method: "For
	// client requests, an empty string means GET").
	idempotent := []string{
		http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodPut, http.MethodDelete, "",
	}

	keys := map[string]func(*http.Request){
		"no key":            nil,
		"Idempotency-Key":   func(req *http.Request) { req.Header.Set("Idempotency-Key", "one") },
		"X-Idempotency-Key": func(req *http.Request) { req.Header.Set("X-Idempotency-Key", "one") },
		"a key of no value": func(req *http.Request) { req.Header["Idempotency-Key"] = nil },
		"another header":    func(req *http.Request) { req.Header.Set("Idempotency", "one") },
	}

	for _, method := range append(idempotent, http.MethodPost, http.MethodPatch, http.MethodConnect, "PROPFIND", "get") {
		for name, key := range keys {
			again := slices.Contains(idempotent, method) || name != "no key" && name != "another header"

			for cause, failure := range map[string]answer{
				"a 503":    {status: http.StatusServiceUnavailable},
				"an error": {err: errFlaky},
			} {
				base := &scripted{script: failing(1, failure)}

				// As written: http.NewRequest fills an empty method in.
				_, _ = send(t, base, quick(1), method, func(req *http.Request) {
					req.Method = method

					if key != nil {
						key(req)
					}
				})

				if want := map[bool]int{true: 2, false: 1}[again]; len(base.attempts()) != want {
					t.Errorf(
						"%s with %s, after %s: %d attempts, want %d",
						method,
						name,
						cause,
						len(base.attempts()),
						want,
					)
				}
			}
		}
	}
}

// TestStatuses: of every status, the six that say the server could not
// answer now are asked again; or, of Options that name their own, those and
// no other.
func TestStatuses(t *testing.T) {
	t.Parallel()

	six := []int{
		http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout,
	}

	for name, named := range map[string]struct {
		statuses []int
		again    []int
	}{
		"no Statuses":               {nil, six},
		"Statuses of none":          {[]int{}, six},
		"four of the six":           {[]int{429, 502, 503, 504}, []int{429, 502, 503, 504}},
		"one that is not of them":   {[]int{425}, []int{425}},
		"one of them and one not":   {[]int{503, 404}, []int{503, 404}},
		"the same one twice":        {[]int{503, 503}, []int{503}},
		"the first and last of all": {[]int{100, 999}, []int{100, 999}},
	} {
		options := quick(1)
		options.Statuses = named.statuses

		for _, status := range append(seq(100, 599), 999) {
			base := &scripted{script: failing(1, answer{status: status})}

			got, err := send(t, base, options, http.MethodGet, nil)
			if err != nil {
				t.Fatalf("%s, status %d: %v", name, status, err)
			}

			want, attempts := status, 1
			if slices.Contains(named.again, status) {
				want, attempts = http.StatusOK, 2
			}

			if got != want || len(base.attempts()) != attempts {
				t.Errorf(
					"%s, status %d: %d after %d attempts; want %d after %d",
					name,
					status,
					got,
					len(base.attempts()),
					want,
					attempts,
				)
			}
		}
	}
}

// seq is every number from first to last.
func seq(first, last int) []int {
	numbers := make([]int, 0, last-first+1)

	for number := first; number <= last; number++ {
		numbers = append(numbers, number)
	}

	return numbers
}

// TestAStatusNamedMakesNoRequestSafe: a status of Options.Statuses sends
// again the requests that are safe to send twice, and no other. But 429,
// which is no answer to its request
// (TestARequestRefusedForBeingTooManyIsSentAgain).
func TestAStatusNamedMakesNoRequestSafe(t *testing.T) {
	t.Parallel()

	options := quick(1)
	options.Statuses = []int{http.StatusServiceUnavailable}

	key := func(req *http.Request) { req.Header["Idempotency-Key"] = nil }

	for name, request := range map[string]struct {
		edit     func(*http.Request)
		attempts int
	}{
		"a POST":                        {nil, 1},
		"a POST with a key of no value": {key, 2},
		"one whose body is a stream": {func(req *http.Request) {
			key(req)

			req.Body = io.NopCloser(strings.NewReader("a stream"))
		}, 1},
	} {
		base := &scripted{script: failing(1, answer{status: http.StatusServiceUnavailable})}

		_, _ = send(t, base, options, http.MethodPost, request.edit)

		if sent := len(base.attempts()); sent != request.attempts {
			t.Errorf("%s answered 503: %d attempts, want %d", name, sent, request.attempts)
		}
	}
}

// TestTheStatusesAreTheTransportsOwn: what the caller writes in its slice
// once the transport is made changes nothing.
func TestTheStatusesAreTheTransportsOwn(t *testing.T) {
	t.Parallel()

	options := quick(1)
	options.Statuses = []int{http.StatusServiceUnavailable}

	base := &scripted{script: []answer{{status: http.StatusServiceUnavailable}, {status: http.StatusNotFound}}}
	transport := retry.NewTransport(base, options)

	options.Statuses[0] = http.StatusNotFound

	for _, want := range []int{http.StatusNotFound, http.StatusOK} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://server.test/", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}

		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}

		_ = resp.Body.Close()

		if resp.StatusCode != want {
			t.Errorf("status %d, want %d", resp.StatusCode, want)
		}
	}

	// A 503 sent again and answered 404, which is not; then a 200.
	if sent := len(base.attempts()); sent != 3 {
		t.Errorf("%d attempts, want 3", sent)
	}
}

// clocked sends one GET for each round through a transport with options,
// over a base that answers from script, on testing/synctest's clock: time
// passes in the transport's own waits and nowhere else, so each wait is
// exact. It returns the waits of each round, one before each retry.
func clocked(t *testing.T, rounds int, options retry.Options, script []answer) [][]time.Duration {
	t.Helper()

	waited := make([][]time.Duration, 0, rounds)

	synctest.Test(t, func(t *testing.T) {
		for range rounds {
			base := &scripted{script: script}

			if _, err := send(t, base, options, http.MethodGet, nil); err != nil {
				t.Fatal(err)
			}

			sent := base.attempts()
			round := make([]time.Duration, 0, len(sent))

			for index := range len(sent) - 1 {
				round = append(round, sent[index+1].at.Sub(sent[index].at))
			}

			waited = append(waited, round)
		}
	})

	return waited
}

// before is the wait before the nth retry, the first being 1, in every
// round.
func before(t *testing.T, waited [][]time.Duration, nth int) []time.Duration {
	t.Helper()

	waits := make([]time.Duration, 0, len(waited))

	for _, round := range waited {
		if len(round) < nth {
			t.Fatalf("a round made %d retries, want %d at least", len(round), nth)
		}

		waits = append(waits, round[nth-1])
	}

	return waits
}

// drawn holds every wait to no less than least and to under most, and to
// both ends of that: of several hundred waits drawn evenly, one comes within
// a tenth of each end.
func drawn(t *testing.T, what string, waits []time.Duration, least, most time.Duration) {
	t.Helper()

	lowest, highest, margin := slices.Min(waits), slices.Max(waits), (most-least)/10

	if lowest < least || highest >= most {
		t.Errorf("%s: the waits go from %v to %v, want all from %v and under %v", what, lowest, highest, least, most)
	}

	if lowest > least+margin || highest < most-margin {
		t.Errorf("%s: the waits go from %v to %v, and do not reach both ends of %v to %v",
			what, lowest, highest, least, most)
	}
}

// TestRetryAfter: what a Retry-After asks for is waited, and a quarter more
// at most, when it is longer than the backoff and no longer than MaxBackoff;
// past MaxBackoff the response comes back; what is no number of seconds and
// no date asks for nothing, and the wait is the backoff's.
func TestRetryAfter(t *testing.T) {
	t.Parallel()

	const (
		first   = time.Millisecond
		longest = 2 * time.Second
	)

	text := func(value string) func() string { return func() string { return value } }
	in := func(wait time.Duration, layout string) func() string {
		return func() string { return time.Now().Add(wait).UTC().Format(layout) }
	}

	cases := map[string]struct {
		value func() string
		again bool
		asked time.Duration
	}{
		"no header value":                  {text(""), true, 0},
		"no seconds":                       {text("0"), true, 0},
		"one second":                       {text("1"), true, time.Second},
		"one second, with zeros before":    {text("0001"), true, time.Second},
		"MaxBackoff":                       {text("2"), true, 2 * time.Second},
		"a second past MaxBackoff":         {text("3"), false, 0},
		"an hour":                          {text("3600"), false, 0},
		"past what a duration holds":       {text("9223372037"), false, 0},
		"the largest 64-bit number":        {text("18446744073709551615"), false, 0},
		"past what 64 bits hold":           {text("18446744073709551616"), false, 0},
		"a negative number":                {text("-1"), true, 0},
		"a number with a plus sign":        {text("+1"), true, 0},
		"a number with a space before":     {text(" 1"), true, 0},
		"digits that are not ASCII":        {text("١"), true, 0},
		"an hour, with a plus sign":        {text("+3600"), true, 0},
		"a fraction":                       {text("1.5"), true, 0},
		"a number with a unit":             {text("1s"), true, 0},
		"words":                            {text("later"), true, 0},
		"a date in the past":               {in(-time.Hour, http.TimeFormat), true, 0},
		"a date that is now":               {in(0, http.TimeFormat), true, 0},
		"a date a second away":             {in(time.Second, http.TimeFormat), true, time.Second},
		"a date at MaxBackoff":             {in(2*time.Second, http.TimeFormat), true, 2 * time.Second},
		"a date a second past MaxBackoff":  {in(3*time.Second, http.TimeFormat), false, 0},
		"a date an hour away":              {in(time.Hour, http.TimeFormat), false, 0},
		"an obsolete date, RFC 850":        {in(-time.Hour, time.RFC850), true, 0},
		"an obsolete date, asctime":        {in(-time.Hour, time.ANSIC), true, 0},
		"RFC 850, a second away":           {in(time.Second, time.RFC850), true, time.Second},
		"asctime, a second away":           {in(time.Second, time.ANSIC), true, time.Second},
		"asctime, a second past the limit": {in(3*time.Second, time.ANSIC), false, 0},
	}

	synctest.Test(t, func(t *testing.T) {
		for name, header := range cases {
			// From a whole second: a date is written to the second, and
			// what it asks for is counted from the moment it is read.
			time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))

			value := header.value()
			base := &scripted{script: failing(1, answer{
				status: http.StatusTooManyRequests,
				header: http.Header{"Retry-After": {value}},
			})}

			status, err := send(
				t,
				base,
				retry.Options{Retries: 1, Backoff: first, MaxBackoff: longest},
				http.MethodGet,
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}

			sent := base.attempts()

			if !header.again {
				if status != http.StatusTooManyRequests || len(sent) != 1 {
					t.Errorf("%s, %q: %d after %d attempts; want the 429 after 1", name, value, status, len(sent))
				}

				continue
			}

			if status != http.StatusOK || len(sent) != 2 {
				t.Errorf("%s, %q: %d after %d attempts; want 200 after 2", name, value, status, len(sent))

				continue
			}

			switch waited := sent[1].at.Sub(sent[0].at); {
			case header.asked == 0 && (waited < first*3/4 || waited >= first*5/4):
				t.Errorf("%s, %q: waited %v, want the backoff's %v, a quarter less or more", name, value, waited, first)
			case header.asked == longest && waited != longest:
				t.Errorf("%s, %q: waited %v, want the %v of MaxBackoff", name, value, waited, longest)
			case header.asked != 0 && (waited < header.asked || waited > min(header.asked*5/4, longest)):
				t.Errorf("%s, %q: waited %v, want %v and a quarter more at most", name, value, waited, header.asked)
			}
		}
	})
}

// TestARetryAfterIsSpread: the wait a Retry-After asks for is drawn from
// what it asks to a quarter more, and to MaxBackoff when that is less, with
// none on MaxBackoff itself.
func TestARetryAfterIsSpread(t *testing.T) {
	t.Parallel()

	const (
		longest = time.Minute
		rounds  = 500
	)

	for asked, most := range map[time.Duration]time.Duration{
		4 * time.Second:  5 * time.Second,
		48 * time.Second: longest,
		50 * time.Second: longest,
	} {
		waited := clocked(
			t,
			rounds,
			retry.Options{Retries: 1, Backoff: time.Millisecond, MaxBackoff: longest},
			failing(1, answer{
				status: http.StatusServiceUnavailable,
				header: http.Header{"Retry-After": {strconv.Itoa(int(asked / time.Second))}},
			}),
		)

		drawn(t, "a Retry-After of "+asked.String(), before(t, waited, 1), asked, most)
	}
}

// TestTheLongerOfBackoffAndRetryAfterIsWaited: a Retry-After that asks for
// less than the backoff does not shorten it, nor does a MaxRetryAfter under
// the backoff: it bounds what a response asks for, and no wait of the
// backoff's.
func TestTheLongerOfBackoffAndRetryAfterIsWaited(t *testing.T) {
	t.Parallel()

	const first = 8 * time.Second

	for name, options := range map[string]retry.Options{
		"no MaxRetryAfter":                  {Retries: 1, Backoff: first, MaxBackoff: time.Minute},
		"a MaxRetryAfter under the backoff": {Retries: 1, Backoff: first, MaxBackoff: time.Minute, MaxRetryAfter: 2 * time.Second},
	} {
		waited := clocked(
			t,
			500,
			options,
			failing(1, answer{
				status: http.StatusServiceUnavailable,
				header: http.Header{"Retry-After": {"1"}},
			}),
		)

		drawn(t, "a Retry-After of a second, a Backoff of eight, "+name, before(t, waited, 1), first*3/4, first*5/4)
		drawn(t, "Delay after a Retry-After of a second, a Backoff of eight, "+name,
			delays(t, options, 1, &http.Response{Header: asking("1")}), first*3/4, first*5/4)
	}
}

// TestMaxRetryAfterIsABoundOfItsOwn: a MaxRetryAfter that is named is how
// long a Retry-After may ask for and be obeyed, as seconds or as a date,
// above MaxBackoff or below it; the wait is what was asked to a quarter
// more, and MaxRetryAfter at most; Delay says the same; and the backoff's
// waits are MaxBackoff's still.
func TestMaxRetryAfterIsABoundOfItsOwn(t *testing.T) {
	t.Parallel()

	const first = time.Millisecond

	above := retry.Options{Retries: 1, Backoff: first, MaxBackoff: 2 * time.Second, MaxRetryAfter: 10 * time.Second}
	below := retry.Options{Retries: 1, Backoff: first, MaxBackoff: 10 * time.Second, MaxRetryAfter: 2 * time.Second}
	alone := retry.Options{Retries: 1, Backoff: first, MaxRetryAfter: time.Minute}

	cases := map[string]struct {
		options retry.Options
		asked   time.Duration
		// The most the wait is, and none when the request is not sent again.
		most time.Duration
	}{
		"above MaxBackoff, asked for MaxBackoff":           {above, 2 * time.Second, 2500 * time.Millisecond},
		"above MaxBackoff, asked for a second past it":     {above, 3 * time.Second, 3750 * time.Millisecond},
		"above MaxBackoff, asked for nearly all":           {above, 9 * time.Second, 10 * time.Second},
		"above MaxBackoff, asked for MaxRetryAfter":        {above, 10 * time.Second, 10 * time.Second},
		"above MaxBackoff, asked for a second too many":    {above, 11 * time.Second, 0},
		"below MaxBackoff, asked for a second":             {below, time.Second, 1250 * time.Millisecond},
		"below MaxBackoff, asked for MaxRetryAfter":        {below, 2 * time.Second, 2 * time.Second},
		"below MaxBackoff, asked for a second too many":    {below, 3 * time.Second, 0},
		"below MaxBackoff, asked for MaxBackoff":           {below, 10 * time.Second, 0},
		"no MaxBackoff named, asked for its 30 seconds":    {alone, 30 * time.Second, 37500 * time.Millisecond},
		"no MaxBackoff named, asked for a second past it":  {alone, 31 * time.Second, 38750 * time.Millisecond},
		"no MaxBackoff named, asked for MaxRetryAfter":     {alone, time.Minute, time.Minute},
		"no MaxBackoff named, asked for a second too many": {alone, 61 * time.Second, 0},
	}

	// Written when it is sent: a date is counted from the moment it is read.
	forms := map[string]func(time.Duration) string{
		"seconds": func(asked time.Duration) string { return strconv.Itoa(int(asked / time.Second)) },
		"a date":  func(asked time.Duration) string { return time.Now().Add(asked).UTC().Format(http.TimeFormat) },
	}

	synctest.Test(t, func(t *testing.T) {
		for name, held := range cases {
			for form, written := range forms {
				// From a whole second, as in TestRetryAfter.
				time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))

				header := asking(written(held.asked))

				delay, obeyed := held.options.Delay(1, &http.Response{Header: header})
				if obeyed != (held.most != 0) || obeyed && (delay < held.asked || delay > held.most) ||
					!obeyed && delay != 0 {
					t.Errorf(
						"%s, as %s: Delay = %v, %t; want from %v to %v",
						name,
						form,
						delay,
						obeyed,
						held.asked,
						held.most,
					)
				}

				base := &scripted{script: failing(1, answer{status: http.StatusTooManyRequests, header: header})}

				status, err := send(t, base, held.options, http.MethodGet, nil)
				if err != nil {
					t.Fatal(err)
				}

				sent := base.attempts()

				if held.most == 0 {
					if status != http.StatusTooManyRequests || len(sent) != 1 {
						t.Errorf("%s, as %s: %d after %d attempts; want the 429 after 1", name, form, status, len(sent))
					}

					continue
				}

				if status != http.StatusOK || len(sent) != 2 {
					t.Errorf("%s, as %s: %d after %d attempts; want 200 after 2", name, form, status, len(sent))

					continue
				}

				if waited := sent[1].at.Sub(sent[0].at); waited < held.asked || waited > held.most {
					t.Errorf("%s, as %s: waited %v, want from %v to %v", name, form, waited, held.asked, held.most)
				}
			}
		}
	})

	const rounds = 500

	// The spread stops at MaxRetryAfter, and not at MaxBackoff.
	for name, spread := range map[string]struct {
		options     retry.Options
		asked, most time.Duration
	}{
		"past MaxBackoff":            {above, 4 * time.Second, 5 * time.Second},
		"near a MaxRetryAfter above": {above, 9 * time.Second, 10 * time.Second},
		"near a MaxRetryAfter below": {
			retry.Options{Retries: 1, Backoff: first, MaxBackoff: time.Minute, MaxRetryAfter: 10 * time.Second},
			9 * time.Second, 10 * time.Second,
		},
	} {
		header := asking(strconv.Itoa(int(spread.asked / time.Second)))

		waited := clocked(
			t,
			rounds,
			spread.options,
			failing(1, answer{status: http.StatusServiceUnavailable, header: header}),
		)

		drawn(t, "a Retry-After "+name, before(t, waited, 1), spread.asked, spread.most)
		drawn(t, "Delay after a Retry-After "+name,
			delays(t, spread.options, 1, &http.Response{Header: header}), spread.asked, spread.most)
	}

	// The backoff doubles up to MaxBackoff, whichever of the two is the
	// longer: 1s, 2s, then 4s cut to 2s; and 8s, then 16s cut to 10s.
	short := retry.Options{Retries: 3, Backoff: time.Second, MaxBackoff: 2 * time.Second, MaxRetryAfter: time.Minute}
	long := retry.Options{
		Retries:       2,
		Backoff:       8 * time.Second,
		MaxBackoff:    10 * time.Second,
		MaxRetryAfter: 2 * time.Second,
	}

	for cause, failure := range map[string]answer{
		"an error": {err: errFlaky},
		"a 503":    {status: http.StatusServiceUnavailable},
	} {
		waited := clocked(t, rounds, short, failing(3, failure))

		drawn(t, "a MaxBackoff under MaxRetryAfter, retry 3 after "+cause,
			before(t, waited, 3), 1500*time.Millisecond, 2*time.Second)

		waited = clocked(t, rounds, long, failing(2, failure))

		drawn(t, "a MaxBackoff over MaxRetryAfter, retry 2 after "+cause,
			before(t, waited, 2), 7500*time.Millisecond, 10*time.Second)
	}

	drawn(t, "Delay, a MaxBackoff under MaxRetryAfter, retry 3", delays(t, short, 3, nil),
		1500*time.Millisecond, 2*time.Second)
	drawn(t, "Delay, a MaxBackoff over MaxRetryAfter, retry 2", delays(t, long, 2, nil),
		7500*time.Millisecond, 10*time.Second)

	// A MaxRetryAfter past the 30 seconds of a MaxBackoff that is not named
	// leaves them as they are: 500ms doubled six times is 32s, cut to 30s.
	drawn(t, "Delay, no MaxBackoff named under a MaxRetryAfter of 45s, retry 7",
		delays(t, retry.Options{MaxRetryAfter: 45 * time.Second}, 7, nil), 22500*time.Millisecond, 30*time.Second)
}

// TestBackoff: the wait before each retry is drawn between three quarters
// and five quarters of Backoff doubled each time, or to MaxBackoff when that
// is less, and never on it.
func TestBackoff(t *testing.T) {
	t.Parallel()

	const (
		first   = 40 * time.Millisecond
		longest = 100 * time.Millisecond
		retries = 4
		rounds  = 500
	)

	waited := clocked(
		t,
		rounds,
		retry.Options{Retries: retries, Backoff: first, MaxBackoff: longest},
		failing(retries, answer{err: errFlaky}),
	)

	// 40ms, 80ms, then 160ms and 320ms cut to the 100ms of MaxBackoff.
	drawn(t, "retry 1", before(t, waited, 1), 30*time.Millisecond, 50*time.Millisecond)
	drawn(t, "retry 2", before(t, waited, 2), 60*time.Millisecond, 100*time.Millisecond)
	drawn(t, "retry 3", before(t, waited, 3), 75*time.Millisecond, longest)
	drawn(t, "retry 4", before(t, waited, 4), 75*time.Millisecond, longest)
}

// TestBackoffAtTheEdges: a Backoff past MaxBackoff waits as MaxBackoff does;
// the largest MaxBackoff leaves the first waits as they are; and a wait
// doubled more times than a duration has bits is still MaxBackoff's.
func TestBackoffAtTheEdges(t *testing.T) {
	t.Parallel()

	const (
		longest = 20 * time.Millisecond
		largest = time.Duration(1<<63 - 1)
		rounds  = 500
	)

	for name, backoff := range map[string]time.Duration{
		"a Backoff past MaxBackoff": time.Hour,
		"the largest Backoff":       largest,
	} {
		waited := clocked(
			t,
			rounds,
			retry.Options{Retries: 2, Backoff: backoff, MaxBackoff: longest},
			failing(2, answer{err: errFlaky}),
		)

		drawn(t, name+", retry 1", before(t, waited, 1), longest*3/4, longest)
		drawn(t, name+", retry 2", before(t, waited, 2), longest*3/4, longest)
	}

	waited := clocked(
		t,
		rounds,
		retry.Options{Retries: 2, Backoff: 20 * time.Millisecond, MaxBackoff: largest},
		failing(2, answer{err: errFlaky}),
	)

	drawn(t, "the largest MaxBackoff, retry 1", before(t, waited, 1), 15*time.Millisecond, 25*time.Millisecond)
	drawn(t, "the largest MaxBackoff, retry 2", before(t, waited, 2), 30*time.Millisecond, 50*time.Millisecond)

	// A nanosecond is a wait, and not the zero that stands for a default.
	for name, options := range map[string]retry.Options{
		"a Backoff of a nanosecond":    {Retries: 1, Backoff: 1, MaxBackoff: time.Hour},
		"a MaxBackoff of a nanosecond": {Retries: 1, Backoff: time.Hour, MaxBackoff: 1},
	} {
		if smallest := clocked(t, 1, options, failing(1, answer{err: errFlaky})); smallest[0][0] > 1 {
			t.Errorf("%s: waited %v", name, smallest[0][0])
		}
	}

	// A millisecond doubled 79 times is past what a duration holds, and
	// past it twice over.
	const doublings = 80

	waited = clocked(
		t,
		rounds/10,
		retry.Options{Retries: doublings, Backoff: time.Millisecond, MaxBackoff: longest},
		failing(doublings, answer{err: errFlaky}),
	)

	// 16ms is the last wait under MaxBackoff: every wait after it, of every
	// round, is MaxBackoff's.
	var late []time.Duration

	for nth := 6; nth <= doublings; nth++ {
		late = append(late, before(t, waited, nth)...)
	}

	drawn(t, "retries 6 to 80", late, longest*3/4, longest)
}

// TestRetries: a request is sent again Retries times, and no more.
func TestRetries(t *testing.T) {
	t.Parallel()

	for retries := range 5 {
		base := &scripted{script: failing(retries+3, answer{status: http.StatusServiceUnavailable})}

		status, err := send(t, base, quick(retries), http.MethodGet, nil)
		if err != nil || status != http.StatusServiceUnavailable || len(base.attempts()) != retries+1 {
			t.Errorf("Retries %s: %d, %v after %d attempts; want the 503 after %d",
				strconv.Itoa(retries), status, err, len(base.attempts()), retries+1)
		}
	}
}

// TestTheDefaults: Options that name no Backoff wait half a second, a
// quarter less or more, and Options that name no MaxBackoff obey a
// Retry-After of 30 seconds and none of 31, as the docs say.
func TestTheDefaults(t *testing.T) {
	t.Parallel()

	const rounds = 500

	waited := clocked(t, rounds, retry.Options{Retries: 1}, failing(1, answer{err: errFlaky}))

	drawn(t, "no Backoff named", before(t, waited, 1), 375*time.Millisecond, 625*time.Millisecond)

	for asked, again := range map[time.Duration]bool{
		29 * time.Second: true,
		30 * time.Second: true,
		31 * time.Second: false,
	} {
		waited = clocked(t, 1, retry.Options{Retries: 1, Backoff: time.Millisecond}, failing(1, answer{
			status: http.StatusServiceUnavailable,
			header: http.Header{"Retry-After": {strconv.Itoa(int(asked / time.Second))}},
		}))

		const longest = 30 * time.Second

		switch {
		case !again && len(waited[0]) != 0:
			t.Errorf("with no MaxBackoff named, a Retry-After of %v was obeyed, with a wait of %v", asked, waited[0])
		case again && (len(waited[0]) != 1 || waited[0][0] < asked || waited[0][0] > longest):
			t.Errorf("with no MaxBackoff named, a Retry-After of %v: waits %v, want one from that to %v",
				asked, waited[0], longest)
		}
	}
}

// delays is what Delay gives several hundred times, for one retry after one
// answer, which have all to be obeyed.
func delays(t *testing.T, options retry.Options, nth int, resp *http.Response) []time.Duration {
	t.Helper()

	const rounds = 500

	waits := make([]time.Duration, 0, rounds)

	for range rounds {
		wait, obeyed := options.Delay(nth, resp)
		if !obeyed {
			t.Fatalf("Delay(%d) of %+v is not obeyed", nth, options)
		}

		waits = append(waits, wait)
	}

	return waits
}

// asking is the header of a response that asks, with Retry-After, for value.
func asking(value string) http.Header {
	return http.Header{"Retry-After": {value}}
}

// TestDelayIsTheTransportsWait: Delay draws what a transport of the same
// Options waits, the cases of TestBackoff, TestBackoffAtTheEdges,
// TestARetryAfterIsSpread, TestTheLongerOfBackoffAndRetryAfterIsWaited and
// TestTheDefaults over again, with nothing sent.
func TestDelayIsTheTransportsWait(t *testing.T) {
	t.Parallel()

	const (
		first   = 40 * time.Millisecond
		longest = 100 * time.Millisecond
		largest = time.Duration(1<<63 - 1)
	)

	options := retry.Options{Backoff: first, MaxBackoff: longest}

	drawn(t, "retry 1", delays(t, options, 1, nil), 30*time.Millisecond, 50*time.Millisecond)
	drawn(t, "retry 2", delays(t, options, 2, nil), 60*time.Millisecond, longest)
	drawn(t, "retry 3", delays(t, options, 3, nil), 75*time.Millisecond, longest)
	drawn(t, "retry 80", delays(t, options, 80, nil), 75*time.Millisecond, longest)
	drawn(t, "the last retry there is", delays(t, options, math.MaxInt, nil), 75*time.Millisecond, longest)

	drawn(t, "no Backoff named", delays(t, retry.Options{}, 1, nil), 375*time.Millisecond, 625*time.Millisecond)
	drawn(t, "no MaxBackoff named", delays(t, retry.Options{Backoff: time.Hour}, 1, nil),
		22500*time.Millisecond, 30*time.Second)
	drawn(
		t,
		"a Backoff past MaxBackoff",
		delays(t, retry.Options{Backoff: time.Hour, MaxBackoff: longest}, 1, nil),
		75*time.Millisecond,
		longest,
	)
	drawn(t, "the largest MaxBackoff", delays(t, retry.Options{Backoff: first, MaxBackoff: largest}, 2, nil),
		60*time.Millisecond, 100*time.Millisecond)

	// What a response asks for, when that is longer than the backoff, and
	// whatever its status: the status is the caller's to have read.
	options = retry.Options{Backoff: time.Millisecond, MaxBackoff: time.Minute}

	for _, status := range []int{http.StatusServiceUnavailable, http.StatusOK, http.StatusNotFound, 0} {
		name := "a Retry-After of four seconds, with a " + strconv.Itoa(status)

		drawn(
			t,
			name,
			delays(t, options, 1, &http.Response{StatusCode: status, Header: asking("4")}),
			4*time.Second,
			5*time.Second,
		)
	}

	drawn(
		t,
		"a Retry-After near MaxBackoff",
		delays(t, options, 1, &http.Response{StatusCode: http.StatusTooManyRequests, Header: asking("50")}),
		50*time.Second,
		time.Minute,
	)

	options = retry.Options{Backoff: 8 * time.Second, MaxBackoff: time.Minute}

	drawn(
		t,
		"a Retry-After under the backoff",
		delays(t, options, 1, &http.Response{StatusCode: http.StatusTooManyRequests, Header: asking("1")}),
		6*time.Second,
		10*time.Second,
	)
	drawn(
		t,
		"a Retry-After under the second backoff",
		delays(t, options, 2, &http.Response{StatusCode: http.StatusTooManyRequests, Header: asking("1")}),
		12*time.Second,
		20*time.Second,
	)

	// A response that asks for nothing is a wait of the backoff's, as an
	// attempt that failed is; so is one with no header at all.
	for name, resp := range map[string]*http.Response{
		"no Retry-After": {StatusCode: http.StatusServiceUnavailable, Header: http.Header{}},
		"no header":      {StatusCode: http.StatusServiceUnavailable},
		"words":          {StatusCode: http.StatusServiceUnavailable, Header: asking("later")},
	} {
		drawn(t, name, delays(t, options, 1, resp), 6*time.Second, 10*time.Second)
	}
}

// TestDelayIsNotObeyedPastMaxBackoff: a response that asks for longer than
// MaxBackoff gets no wait, and the false a transport gives the request up
// on; one that asks for MaxBackoff gets it, and not a moment more.
func TestDelayIsNotObeyedPastMaxBackoff(t *testing.T) {
	t.Parallel()

	const longest = 2 * time.Second

	options := retry.Options{Backoff: time.Millisecond, MaxBackoff: longest}

	synctest.Test(t, func(t *testing.T) {
		// From a whole second, as in TestRetryAfter.
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))

		in := func(wait time.Duration) string { return time.Now().Add(wait).UTC().Format(http.TimeFormat) }

		for value, want := range map[string]struct {
			wait   time.Duration
			obeyed bool
		}{
			"2":              {longest, true},
			"3":              {0, false},
			"3600":           {0, false},
			in(longest):      {longest, true},
			in(3 * longest):  {0, false},
			in(-time.Second): {time.Millisecond, true},
		} {
			for _, nth := range []int{1, 7} {
				wait, obeyed := options.Delay(
					nth,
					&http.Response{StatusCode: http.StatusTooManyRequests, Header: asking(value)},
				)

				// The backoff's own wait, where the header asks for none.
				within := wait == want.wait || want.wait == time.Millisecond && wait > 0 && wait < longest

				if obeyed != want.obeyed || !within {
					t.Errorf("Delay(%d) after a Retry-After of %q = %v, %t; want %v, %t",
						nth, value, wait, obeyed, want.wait, want.obeyed)
				}
			}
		}
	})

	// With no MaxBackoff named, the 30 seconds of the default.
	for value, want := range map[string]bool{"30": true, "31": false} {
		if _, obeyed := (retry.Options{}).Delay(
			1,
			&http.Response{StatusCode: http.StatusServiceUnavailable, Header: asking(value)},
		); obeyed != want {
			t.Errorf("with no MaxBackoff named, a Retry-After of %s is obeyed: %t, want %t", value, obeyed, want)
		}
	}
}

// TestDelayHasNoPartInWhetherToSendAgain: Retries, Statuses and Within
// change no wait, and a wait is given for a retry past Retries.
func TestDelayHasNoPartInWhetherToSendAgain(t *testing.T) {
	t.Parallel()

	for name, options := range map[string]retry.Options{
		"no Retries":            {Backoff: 8 * time.Second, MaxBackoff: time.Minute},
		"one retry":             {Retries: 1, Backoff: 8 * time.Second, MaxBackoff: time.Minute},
		"a status of its own":   {Backoff: 8 * time.Second, MaxBackoff: time.Minute, Statuses: []int{404}},
		"the largest Retries":   {Retries: math.MaxInt, Backoff: 8 * time.Second, MaxBackoff: time.Minute},
		"statuses and retries":  {Retries: 3, Backoff: 8 * time.Second, MaxBackoff: time.Minute, Statuses: []int{429}},
		"a Within that is over": {Backoff: 8 * time.Second, MaxBackoff: time.Minute, Within: time.Nanosecond},
	} {
		drawn(
			t,
			name,
			delays(t, options, 2, &http.Response{StatusCode: http.StatusServiceUnavailable, Header: asking("1")}),
			12*time.Second,
			20*time.Second,
		)
	}
}

// TestDelayRefusesWhatHasNoMeaning: a retry below the first and a negative
// wait, in Delay's own name; and nothing of what it does not read.
func TestDelayRefusesWhatHasNoMeaning(t *testing.T) {
	t.Parallel()

	refusal := func(options retry.Options, nth int) (said any) {
		defer func() { said = recover() }()

		options.Delay(nth, nil)

		return nil
	}

	for name, call := range map[string]struct {
		options retry.Options
		nth     int
	}{
		"retry 0":                   {retry.Options{}, 0},
		"retry -1":                  {retry.Options{}, -1},
		"the most negative retry":   {retry.Options{}, math.MinInt},
		"a negative Backoff":        {retry.Options{Backoff: -1}, 1},
		"a negative MaxBackoff":     {retry.Options{MaxBackoff: -1}, 1},
		"a negative MaxRetryAfter":  {retry.Options{MaxRetryAfter: -1}, 1},
		"the most negative Backoff": {retry.Options{Backoff: math.MinInt64, MaxBackoff: time.Second}, 1},
		"the most negative MaxRetryAfter": {
			retry.Options{Backoff: time.Second, MaxBackoff: time.Second, MaxRetryAfter: math.MinInt64}, 1,
		},
	} {
		if said, worded := refusal(call.options, call.nth).(string); !worded ||
			!strings.HasPrefix(said, "retry: Delay ") {
			t.Errorf("%s: Delay panicked with %q, want a refusal in its name", name, said)
		}
	}

	for name, call := range map[string]struct {
		options retry.Options
		nth     int
	}{
		"the zero Options":     {retry.Options{}, 1},
		"a nanosecond of each": {retry.Options{Backoff: 1, MaxBackoff: 1, MaxRetryAfter: 1}, 1},
		"the largest of each": {
			retry.Options{
				Retries: math.MaxInt, Backoff: math.MaxInt64, MaxBackoff: math.MaxInt64, MaxRetryAfter: math.MaxInt64,
			},
			math.MaxInt,
		},
		"a MaxRetryAfter under MaxBackoff": {retry.Options{MaxBackoff: time.Minute, MaxRetryAfter: time.Second}, 1},
		// What NewTransport refuses and Delay does not read.
		"a negative Retries":           {retry.Options{Retries: -1}, 1},
		"a negative Within":            {retry.Options{Within: -1}, 1},
		"a status no response has":     {retry.Options{Statuses: []int{99, 1000}}, 1},
		"statuses at the edges of all": {retry.Options{Statuses: []int{100, 999}}, 1},
	} {
		if said := refusal(call.options, call.nth); said != nil {
			t.Errorf("%s: Delay panicked: %v", name, said)
		}
	}
}
