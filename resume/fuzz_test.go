package resume_test

import (
	"bytes"
	"errors"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"testing"
	"testing/synctest"

	"go.farcloser.world/xhttp/resume"
)

// size is the length of the content FuzzTheRest downloads: one more than a
// uint8 holds, so that every byte the fuzzer names as the one reached is
// within it and short of its end.
const size = 256

var errCut = errors.New("the connection was cut")

// span is the end of the range and the length a Content-Range names for the
// content from the byte reached, read as RFC 9110 section 14.4 writes one
// and not as the package does: "bytes" in either case of each letter
// (section 14.1), the two positions and the length as digits, however many,
// or "*" for the length. The range starts at reached
// and ends before the length, which is length when that is known, below
// zero when it is not, and then the one the header names, if an int64
// holds it.
func span(spans *regexp.Regexp, value string, reached, length int64) (until, total int64, valid bool) {
	parts := spans.FindStringSubmatch(value)
	if parts == nil {
		return 0, 0, false
	}

	first, _ := new(big.Int).SetString(parts[1], 10)
	last, _ := new(big.Int).SetString(parts[2], 10)
	complete := big.NewInt(length)

	if parts[3] != "*" {
		complete, _ = new(big.Int).SetString(parts[3], 10)

		if !complete.IsInt64() || length >= 0 && complete.Int64() != length {
			return 0, 0, false
		}
	}

	if first.Cmp(big.NewInt(reached)) != 0 || last.Cmp(first) < 0 || last.Cmp(complete) >= 0 {
		return 0, 0, false
	}

	return last.Int64() + 1, complete.Int64(), true
}

// second is what a server answers the request for the rest, each part the
// fuzzer's.
type second struct {
	status          int
	span, tag, date string
	body            []byte
}

// FuzzTheRest: whatever a server answers the request for the rest, the
// caller reads what it had read, then the bytes of that answer's range and
// nothing past it, exactly when the answer is a 206 whose Content-Range
// starts at the byte reached and fits the content's length, and that names
// the validator again; the read ends without an error exactly when every
// byte of the length was read. Any other answer gives the caller none of
// its bytes, and the error of the read that failed. The truth of a
// Content-Range is a regular expression and math/big.
func FuzzTheRest(f *testing.F) {
	const (
		reached = 100
		weak    = `W/"v1"`
		other   = `"v2"`
	)

	for _, value := range []string{
		"bytes 100-255/256", "bytes 100-255/*", "bytes 100-199/256", "bytes 100-100/256", "bytes 99-255/256",
		"bytes 101-255/256", "bytes 100-256/256", "bytes 100-255/257", "bytes 100-255/255", "bytes 100-99/256",
		"bytes 100-255/0", "bytes=100-255/256", "bytes 100-255", "bytes -255/256", "bytes 100-/256", "bytes 100-255/",
		"items 100-255/256", "Bytes 100-255/256", "BYTES 100-255/256", "byteſ 100-255/256", "bytes  100-255/256", "bytes 0100-0255/0256", "bytes +100-255/256",
		"bytes 100-255/256 ", " bytes 100-255/256", "bytes 100-255/256/256", "bytes 100-2 55/256", "bytes 1٠0-255/256",
		"bytes 100-255/18446744073709551616", "bytes 100-9223372036854775806/9223372036854775807",
		"bytes 100-9223372036854775807/9223372036854775808", "bytes 100-18446744073709551615/*", "bytes */256", "",
	} {
		f.Add(http.StatusPartialContent, value, strong, modified, uint8(reached), content[reached:size])
	}

	for _, status := range []int{http.StatusOK, http.StatusRequestedRangeNotSatisfiable, http.StatusServiceUnavailable, 0} {
		f.Add(status, "bytes 100-255/256", strong, modified, uint8(reached), content[reached:size])
	}

	for _, validators := range [][2]string{
		{weak, modified}, {other, later}, {"", ""}, {strong, ""}, {"", modified}, {`"v1" `, modified + " "}, {"v1", later},
	} {
		f.Add(http.StatusPartialContent, "bytes 100-255/256", validators[0], validators[1], uint8(reached),
			content[reached:size])
	}

	for _, body := range [][]byte{nil, content[reached : size-1], content[reached : size+1], content[:size]} {
		f.Add(http.StatusPartialContent, "bytes 100-255/256", strong, modified, uint8(reached), body)
	}

	f.Add(http.StatusPartialContent, "bytes 0-255/256", strong, modified, uint8(0), content[:size])
	f.Add(http.StatusPartialContent, "bytes 255-255/256", strong, modified, uint8(size-1), content[size-1:size])

	spans := regexp.MustCompile(`^[Bb][Yy][Tt][Ee][Ss] (\d+)-(\d+)/(\d+|\*)$`)

	f.Fuzz(func(t *testing.T, status int, value, tag, date string, reached uint8, body []byte) {
		reply := second{status: status, span: value, tag: tag, date: date, body: body}

		// A first answer of each validator, which says its length or says none.
		for _, first := range []http.Header{tagged(), dated()} {
			for _, length := range []int64{size, -1} {
				carried(t, spans, first, length, int64(reached), reply)
			}
		}
	})
}

// carried is FuzzTheRest's check of one reply to the request for the rest
// of a content whose first answer had the header first, said length of it,
// and failed at the byte reached.
func carried(t *testing.T, spans *regexp.Regexp, first http.Header, length, reached int64, reply second) {
	t.Helper()

	said, validator := reply.tag, first.Get("ETag")
	if validator == "" {
		said, validator = reply.date, first.Get("Last-Modified")
	}

	want, failure := content[:reached], errCut

	until, total, valid := span(spans, reply.span, reached, length)

	rest := reply.status == http.StatusPartialContent && valid && said == validator
	if rest {
		want = slices.Concat(want, reply.body[:min(int64(len(reply.body)), until-reached)])
		failure = io.ErrUnexpectedEOF

		if int64(len(want)) == total {
			failure = nil
		}
	}

	synctest.Test(t, func(t *testing.T) {
		given := &held{Reader: bytes.NewReader(reply.body)}

		base := &canned{responses: []answer{
			answered(http.StatusOK, length, first, &held{Reader: bytes.NewReader(content[:reached]), fails: errCut}),
			answered(reply.status, -1, http.Header{
				"Content-Range": {reply.span}, "Etag": {reply.tag}, "Last-Modified": {reply.date},
			}, given),
		}}

		read, err := through(t, base, resume.Options{Retries: 1})

		if !bytes.Equal(read, want) || !errors.Is(err, failure) {
			t.Fatalf("%d %q, ETag %q, Last-Modified %q, %d bytes, for the rest from %d of %d under %v:\n"+
				"read %d bytes and %v, want %d bytes and %v",
				reply.status, reply.span, reply.tag, reply.date, len(reply.body), reached, length, first,
				len(read), err, len(want), failure)
		}

		if base.given != 2 || !given.closed {
			t.Fatalf("%d %q: %d requests and the answer's body closed %t, want 2 and true",
				reply.status, reply.span, base.given, given.closed)
		}

		// Past the range it names, a rest's body is not read.
		if taken := int64(len(reply.body) - given.Len()); rest && taken > until-reached {
			t.Fatalf("%d %q: %d bytes of the body were read, past the %d of its range",
				reply.status, reply.span, taken, until-reached)
		}
	})
}
