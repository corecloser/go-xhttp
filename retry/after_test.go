package retry_test

import (
	"math"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/xhttp/retry"
)

// TestAfter: what a Retry-After asks for, in each form RFC 9110 section
// 10.2.3 gives it and in none of them. The clock is testing/synctest's, so
// a date is an exact wait.
func TestAfter(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		now := time.Now()

		for name, test := range map[string]struct {
			header http.Header
			wait   time.Duration
			asked  bool
		}{
			"no header":      {http.Header{}, 0, false},
			"a nil header":   {nil, 0, false},
			"an empty value": {asking(""), 0, false},
			"seconds":        {asking("120"), 2 * time.Minute, true},
			"no seconds":     {asking("0"), 0, true},
			"seconds with zeros before": {
				asking("007"), 7 * time.Second, true,
			},
			"the most seconds a Duration holds": {
				asking("9223372036"), 9223372036 * time.Second, true,
			},
			"a second more than a Duration holds": {
				asking("9223372037"), math.MaxInt64, true,
			},
			"more seconds than 64 bits hold": {
				asking("99999999999999999999999999"), math.MaxInt64, true,
			},
			"seconds with a sign": {asking("+5"), 0, false},
			"seconds below zero":  {asking("-5"), 0, false},
			"a fraction":          {asking("1.5"), 0, false},
			"a space before":      {asking(" 5"), 0, false},
			"words":               {asking("soon"), 0, false},
			"a date to come": {
				asking(now.Add(90 * time.Second).UTC().Format(http.TimeFormat)), 90 * time.Second, true,
			},
			"a date in RFC 850's form": {
				asking(now.Add(time.Hour).UTC().Format(time.RFC850)), time.Hour, true,
			},
			"now":         {asking(now.UTC().Format(http.TimeFormat)), 0, true},
			"a date past": {asking(now.Add(-time.Hour).UTC().Format(http.TimeFormat)), 0, true},
			"the first of two": {
				http.Header{"Retry-After": {"3", "600"}}, 3 * time.Second, true,
			},
			"another header": {http.Header{"X-Retry-After": {"3"}}, 0, false},
		} {
			if wait, asked := retry.After(test.header); wait != test.wait || asked != test.asked {
				t.Errorf("%s (%q): %v, %t; want %v, %t", name, test.header, wait, asked, test.wait, test.asked)
			}
		}
	})
}

// TestAfterIsWhatATransportObeys: for a bound it is within, what After
// reads is the least a transport waits, and the least Delay gives.
func TestAfterIsWhatATransportObeys(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		options := retry.Options{Backoff: time.Millisecond, MaxBackoff: time.Millisecond, MaxRetryAfter: time.Hour}

		for _, value := range []string{"0", "1", "1800", "3600", time.Now().Add(20 * time.Minute).UTC().Format(http.TimeFormat)} {
			header := asking(value)

			wait, asked := retry.After(header)
			if !asked {
				t.Fatalf("%q asks for nothing", value)
			}

			delay, obeyed := options.Delay(1, &http.Response{Header: header})
			if !obeyed || delay < wait || delay > max(wait*5/4, 5*time.Millisecond/4) {
				t.Errorf("%q asks for %v: Delay = %v, %t", value, wait, delay, obeyed)
			}
		}

		for _, value := range []string{"3601", "9223372037", "99999999999999999999999999"} {
			if delay, obeyed := options.Delay(1, &http.Response{Header: asking(value)}); obeyed {
				t.Errorf("%q is obeyed, with a wait of %v", value, delay)
			}
		}

		// A bound of the longest Duration is not one that more than a
		// Duration holds is within.
		options.MaxRetryAfter = math.MaxInt64
		if delay, obeyed := options.Delay(1, &http.Response{Header: asking("9223372037")}); obeyed {
			t.Errorf("more seconds than a Duration holds are obeyed, with a wait of %v", delay)
		}
	})
}
