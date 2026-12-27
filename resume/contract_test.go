package resume_test

// The contract, from resume's docs and from RFC 9110 for a range (section
// 14), If-Range (section 13.1.5), what makes a validator strong (sections
// 8.8.1 and 8.8.2.2) and what a 206 names (section 15.3.7):
//   - a GET answered 200 with a strong ETag, or with no ETag and a
//     Last-Modified a second before its Date at least, has a body that is
//     carried on: after a read that fails before the end, the request is
//     sent again with Range from the byte reached and If-Range on the
//     validator, and a 206 that starts at that byte and names that
//     validator again, the ETag or the Last-Modified, is the rest;
//   - the caller reads the content whole, and its request is left as it
//     was;
//   - any other answer ends it: the read fails with the error of the read
//     that failed, and nothing of the answer is given to the caller;
//   - the content has one length, the first answer's Content-Length, or
//     with none the length the first rest names: a rest names a range that
//     starts at the byte reached and fits that length (RFC 9110, 14.4: a
//     last-pos below its first-pos, or a complete-length no greater than
//     its last-pos, is invalid), and the same length if it names one; a
//     content with no length from either is not carried on;
//   - the unit of the range a rest names is bytes, in any case of ASCII
//     (14.1);
//   - no byte past the range a rest names is read, nor past the content's
//     length, and a body that ends before the length is a read that
//     failed (15.3.7: the client inspects Content-Range "to determine
//     what parts are enclosed and whether additional requests are
//     needed"); every byte of the length is the end, whatever the body
//     says then;
//   - the end of a body is io.EOF itself: an error that wraps it is a
//     failure (io.Reader);
//   - the body has its own copy of the request: the caller's is the
//     caller's again once the body is closed, a Read in flight or not;
//   - Retries requests for the rest at most, for one response, all told;
//     one that fails with no response counts;
//   - the context of a request for the rest is done once the body is read
//     to its end, has failed for good, or is closed, and a body that is
//     over is not read again;
//   - each waits first, from Backoff; a context that is done ends the
//     wait, and so does closing the body;
//   - every other response is the base's own, body included: another
//     method, a request with a body, a Range or an If-Range, another
//     status, a weak ETag, a Last-Modified that is not strong, one beside
//     a weak ETag, a response net/http uncompressed, one with a trailer,
//     one that says Accept-Ranges: none; and every response of the zero
//     Options;
//   - a request for the rest is a debug record with the method, the host
//     and the byte reached, and no path and no query; so is one that
//     failed, with its error, and an answer that is not the rest, with its
//     status;
//   - a nil base panics, and so does a negative field.

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
	"go.farcloser.world/xhttp/resume"
	"go.farcloser.world/xhttp/retry"
)

const (
	strong   = `"v1"`
	modified = "Mon, 02 Jan 2006 15:04:05 GMT"
	later    = "Mon, 02 Jan 2006 15:04:06 GMT"
)

// The content of every test: long enough that no read gets all of it.
//
//nolint:gochecknoglobals // read by every test, and written by none
var content = bytes.Repeat([]byte("0123456789abcdef"), 4096)

// asked is what one request to an origin said.
type asked struct {
	method, path, ranged, conditional string
}

// origin is a server whose answers are scripted: the n-th request gets the
// n-th answer, and the last one any request past it.
type origin struct {
	*httptest.Server

	mutex   sync.Mutex
	answers []http.HandlerFunc
	seen    []asked
}

func serve(t *testing.T, answers ...http.HandlerFunc) *origin {
	t.Helper()

	made := &origin{answers: answers}

	made.Server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		made.mutex.Lock()
		answer := made.answers[min(len(made.seen), len(made.answers)-1)]
		made.seen = append(made.seen, asked{
			method:      req.Method,
			path:        req.URL.Path,
			ranged:      req.Header.Get("Range"),
			conditional: req.Header.Get("If-Range"),
		})
		made.mutex.Unlock()

		answer(writer, req)
	}))

	t.Cleanup(made.Close)

	return made
}

func (o *origin) requests() []asked {
	o.mutex.Lock()
	defer o.mutex.Unlock()

	return append([]asked(nil), o.seen...)
}

// file answers as a server of ranges does for data named by the headers it
// is given: all of it, or, for a Range whose If-Range is the validator, what
// is past the byte asked. It sends cut bytes of that and drops the
// connection; all of it when cut is negative.
func file(data []byte, header http.Header, cut int) http.HandlerFunc {
	return func(writer http.ResponseWriter, req *http.Request) {
		maps.Copy(writer.Header(), header)

		sent, status := data, http.StatusOK

		validator := header.Get("ETag")
		if validator == "" {
			validator = header.Get("Last-Modified")
		}

		first, ranged := strings.CutPrefix(req.Header.Get("Range"), "bytes=")
		if ranged && validator != "" && req.Header.Get("If-Range") == validator {
			start, err := strconv.Atoi(strings.TrimSuffix(first, "-"))
			if err != nil || start > len(data) {
				writer.WriteHeader(http.StatusRequestedRangeNotSatisfiable)

				return
			}

			sent, status = data[start:], http.StatusPartialContent

			writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(data)-1, len(data)))
		}

		writer.Header().Set("Content-Length", strconv.Itoa(len(sent)))
		writer.WriteHeader(status)

		if cut < 0 || cut >= len(sent) {
			_, _ = writer.Write(sent)

			return
		}

		_, _ = writer.Write(sent[:cut])

		_ = http.NewResponseController(writer).Flush()

		panic(http.ErrAbortHandler)
	}
}

func tagged() http.Header { return http.Header{"Etag": {strong}} }

func dated() http.Header {
	return http.Header{"Last-Modified": {modified}, "Date": {later}}
}

// quick are Options whose waits no test is long for.
func quick(retries int) resume.Options {
	return resume.Options{Retries: retries, Backoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond}
}

func client(options resume.Options) *http.Client {
	// A transport of its own, and no connection kept: a connection the
	// server dropped is then never the one a later request is sent on.
	base := &http.Transport{DisableKeepAlives: true}

	return &http.Client{Transport: resume.NewTransport(base, options)}
}

// get reads the whole body of a GET, and returns what was read with the
// error that ended it, if one did.
func get(t *testing.T, from *http.Client, url string, edit func(*http.Request)) ([]byte, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	if edit != nil {
		edit(req)
	}

	resp, err := from.Do(req)
	if err != nil {
		t.Fatalf("the request failed before any body: %v", err)
	}

	defer func() { _ = resp.Body.Close() }()

	read, err := io.ReadAll(resp.Body)

	return read, err
}

func TestABodyThatFailsIsCarriedOn(t *testing.T) {
	t.Parallel()

	for name, header := range map[string]http.Header{
		"on a strong ETag":                  tagged(),
		"on a Last-Modified that is strong": dated(),
		"on the ETag, when there are both":  {"Etag": {strong}, "Last-Modified": {modified}, "Date": {modified}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			validator := header.Get("ETag")
			if validator == "" {
				validator = modified
			}

			server := serve(t,
				file(content, header, 1000),
				file(content, header, 30000),
				file(content, header, 0),
				file(content, header, -1),
			)

			read, err := get(t, client(quick(5)), server.URL+"/a/file?token=secret", nil)
			if err != nil {
				t.Fatalf("the read failed: %v", err)
			}

			if !bytes.Equal(read, content) {
				t.Fatalf("read %d bytes that are not the content's %d", len(read), len(content))
			}

			want := []asked{
				{http.MethodGet, "/a/file", "", ""},
				{http.MethodGet, "/a/file", "bytes=1000-", validator},
				{http.MethodGet, "/a/file", "bytes=31000-", validator},
				{http.MethodGet, "/a/file", "bytes=31000-", validator},
			}

			if got := server.requests(); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("the server was asked\n%v\nand not\n%v", got, want)
			}
		})
	}
}

func TestTheCallersRequestIsLeftAsItWas(t *testing.T) {
	t.Parallel()

	server := serve(t, file(content, tagged(), 10), file(content, tagged(), -1))

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("X-Mine", "kept")

	resp, err := client(quick(1)).Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	if _, err = io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}

	if len(req.Header) != 1 || req.Header.Get("X-Mine") != "kept" {
		t.Fatalf("the caller's request has the headers %v", req.Header)
	}

	if resp.Request != req {
		t.Fatal("the response is not of the caller's request")
	}
}

// Each answer to the request for the rest that is not the rest: the read
// fails with the error of the read that failed, and what was read is the
// start of the first content and nothing more.
func TestAnAnswerThatIsNotTheRestEndsIt(t *testing.T) {
	t.Parallel()

	other := bytes.Repeat([]byte("other content..."), 4096)

	partial := func(edit func(http.Header)) http.HandlerFunc {
		return func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("ETag", strong)
			writer.Header().Set("Content-Range", fmt.Sprintf("bytes 1000-%d/%d", len(other)-1, len(other)))
			edit(writer.Header())
			writer.WriteHeader(http.StatusPartialContent)
			_, _ = writer.Write(other[1000:])
		}
	}

	status := func(code int) http.HandlerFunc {
		return func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("ETag", strong)
			writer.WriteHeader(code)
			_, _ = writer.Write(other)
		}
	}

	for name, answer := range map[string]http.HandlerFunc{
		"the content changed, and is sent whole": file(other, http.Header{"Etag": {`"v2"`}}, -1),
		"a server that serves no range":          status(http.StatusOK),
		"a range that cannot be served":          status(http.StatusRequestedRangeNotSatisfiable),
		"a server that fails":                    status(http.StatusServiceUnavailable),
		"a 200 that names the range": func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("ETag", strong)
			writer.Header().Set("Content-Range", fmt.Sprintf("bytes 1000-%d/%d", len(content)-1, len(content)))
			_, _ = writer.Write(content[1000:])
		},
		"a 206 of another content":                 partial(func(header http.Header) { header.Set("ETag", `"v2"`) }),
		"a 206 of a weak tag":                      partial(func(header http.Header) { header.Set("ETag", `W/"v1"`) }),
		"a 206 that names no tag":                  partial(func(header http.Header) { header.Del("ETag") }),
		"a 206 that starts before":                 partial(func(header http.Header) { header.Set("Content-Range", "bytes 999-65535/65536") }),
		"a 206 that starts after":                  partial(func(header http.Header) { header.Set("Content-Range", "bytes 1001-65535/65536") }),
		"a 206 that starts at a signed byte":       partial(func(header http.Header) { header.Set("Content-Range", "bytes +1000-65535/65536") }),
		"a 206 that says no range":                 partial(func(header http.Header) { header.Del("Content-Range") }),
		"a 206 of a range that is not of bytes":    partial(func(header http.Header) { header.Set("Content-Range", "lines 1000-65535/65536") }),
		"a 206 of a unit that is bytes past ASCII": partial(func(header http.Header) { header.Set("Content-Range", "byteſ 1000-65535/65536") }),
		"a 206 of a range with no first byte":      partial(func(header http.Header) { header.Set("Content-Range", "bytes */65536") }),
		"a 206 of a range with no number":          partial(func(header http.Header) { header.Set("Content-Range", "bytes -65535/65536") }),
		"a 206 of a first byte that is no number":  partial(func(header http.Header) { header.Set("Content-Range", "bytes 1000x-65535/65536") }),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := serve(t, file(content, tagged(), 1000), answer)

			read, err := get(t, client(quick(5)), server.URL, nil)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("the read ended with %v, and not with the error of the read that failed", err)
			}

			if !bytes.Equal(read, content[:1000]) {
				t.Fatalf("read %d bytes, which are not the 1000 the first answer gave", len(read))
			}

			if got := len(server.requests()); got != 2 {
				t.Fatalf("the server was asked %d times, and not twice", got)
			}
		})
	}
}

// A 206 that names no validator is not the rest, on a tag or on a date: a
// server that serves a range whatever If-Range says answers so.
func TestARestThatNamesNoValidatorEndsIt(t *testing.T) {
	t.Parallel()

	rest := func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes 1000-%d/*", len(content)-1))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(content[1000:])
	}

	for name, header := range map[string]http.Header{"a tag": tagged(), "a date": dated()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := serve(t, file(content, header, 1000), rest)

			read, err := get(t, client(quick(1)), server.URL, nil)
			if !errors.Is(err, io.ErrUnexpectedEOF) || len(read) != 1000 {
				t.Fatalf("read %d bytes and %v, and not the first 1000 and the read's error", len(read), err)
			}
		})
	}
}

// A 206 on a date names the date it was asked on, or it is not the rest.
func TestARestOfAnotherDate(t *testing.T) {
	t.Parallel()

	rest := func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Last-Modified", later)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes 1000-%d/*", len(content)-1))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(content[1000:])
	}

	server := serve(t, file(content, dated(), 1000), rest)

	read, err := get(t, client(quick(1)), server.URL, nil)
	if !errors.Is(err, io.ErrUnexpectedEOF) || len(read) != 1000 {
		t.Fatalf("read %d bytes and %v, and not the first 1000 and the read's error", len(read), err)
	}
}

// net/http's own server of a content names no ETag, and says the date again
// with a range it serves on If-Range: what it serves is carried on.
func TestTheRestOfNetHTTPsOwnServer(t *testing.T) {
	t.Parallel()

	when, err := http.ParseTime(modified)
	if err != nil {
		t.Fatal(err)
	}

	server := serve(t,
		file(content, dated(), 1000),
		func(writer http.ResponseWriter, req *http.Request) {
			http.ServeContent(writer, req, "", when, bytes.NewReader(content))
		},
	)

	read, err := get(t, client(quick(1)), server.URL, nil)
	if err != nil || !bytes.Equal(read, content) {
		t.Fatalf("read %d bytes and %v, and not the content", len(read), err)
	}

	want := []asked{{http.MethodGet, "/", "", ""}, {http.MethodGet, "/", "bytes=1000-", modified}}
	if got := server.requests(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the server was asked\n%v\nand not\n%v", got, want)
	}
}

func TestTheRequestsForTheRestAreCounted(t *testing.T) {
	t.Parallel()

	// A byte for each request, for ever.
	server := serve(t, file(content, tagged(), 1))

	read, err := get(t, client(quick(3)), server.URL, nil)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("the read ended with %v", err)
	}

	if !bytes.Equal(read, content[:4]) {
		t.Fatalf("read %d bytes, and not the 4 that four answers gave", len(read))
	}

	if got := len(server.requests()); got != 4 {
		t.Fatalf("the server was asked %d times, and not once and three times more", got)
	}

	if last := server.requests()[3].ranged; last != "bytes=3-" {
		t.Fatalf("the last request asked for %q", last)
	}
}

// held is a body that says whether it was closed, and that fails when it
// has an error to fail with: it gives that error with its last bytes, as a
// reader may. Read again once it has ended, it says so.
type held struct {
	*bytes.Reader

	fails  error
	ended  bool
	closed bool
}

var errReadAgain = errors.New("read again after its end")

func (h *held) Read(into []byte) (int, error) {
	if h.ended {
		return 0, errReadAgain
	}

	read, err := h.Reader.Read(into)
	if h.Len() == 0 && h.fails != nil {
		err = h.fails
	}

	h.ended = err != nil

	return read, err
}

func (h *held) Close() error {
	h.closed = true

	return nil
}

// canned is a transport that gives its responses in turn, and runs a
// function of the test's before it gives each.
type canned struct {
	responses []answer
	before    func(nth int)
	given     int
	contexts  []context.Context
}

func (c *canned) RoundTrip(req *http.Request) (*http.Response, error) {
	nth := c.given
	c.given++
	c.contexts = append(c.contexts, req.Context())

	if c.before != nil {
		c.before(nth)
	}

	given := c.responses[nth]

	return &http.Response{
		StatusCode: given.status, ContentLength: given.length, Header: given.header, Body: given.body, Request: req,
	}, nil
}

// answer is what a canned transport makes a response of: its status, the
// length it says its content has, below zero when it says none, its header
// and its body.
type answer struct {
	status int
	length int64
	header http.Header
	body   io.ReadCloser
}

func answered(status int, length int64, header http.Header, body io.ReadCloser) answer {
	return answer{status: status, length: length, header: header, body: body}
}

// through reads the whole body of a GET through a transport of this package
// around base.
func through(t *testing.T, base http.RoundTripper, options resume.Options) ([]byte, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://origin.example/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := resume.NewTransport(base, options).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	return io.ReadAll(resp.Body)
}

// ranged is the header of a rest of the content tagged names.
func ranged(first, last int, total string) http.Header {
	return http.Header{"Etag": {strong}, "Content-Range": {fmt.Sprintf("bytes %d-%d/%s", first, last, total)}}
}

// What a rest gives is held to the content's length, which is the first
// answer's when it has one and the one a rest names when it has none, and
// to the range the rest names.
func TestTheRestIsHeldToTheContentsLength(t *testing.T) {
	t.Parallel()

	const length = 4000

	fails := func(from, until int) *held {
		return &held{Reader: bytes.NewReader(content[from:until]), fails: io.ErrUnexpectedEOF}
	}

	ends := func(from, until int) *held {
		return &held{Reader: bytes.NewReader(content[from:until])}
	}

	for name, test := range map[string]struct {
		length    int64
		responses func() []answer
		// read is how many bytes of the content are read, and whole
		// whether the read ends with no error.
		read  int
		whole bool
		asked int
	}{
		"a rest that names less than was asked is followed by another": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, 1000, ranged(1000, 1999, "4000"), ends(1000, 2000)),
					answered(http.StatusPartialContent, 2000, ranged(2000, 3999, "*"), ends(2000, 4000)),
				}
			},
			read: length, whole: true, asked: 3,
		},
		"a rest that ends before its range does is a read that failed": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1, ranged(1000, 3999, "4000"), ends(1000, 1500)),
					answered(http.StatusPartialContent, -1, ranged(1500, 3999, "4000"), ends(1500, 4000)),
				}
			},
			read: length, whole: true, asked: 3,
		},
		"and the last one, when no request is left": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1, ranged(1000, 3999, "4000"), ends(1000, 1500)),
					answered(http.StatusPartialContent, -1, ranged(1500, 3999, "4000"), ends(1500, 1501)),
					answered(http.StatusPartialContent, -1, ranged(1501, 3999, "4000"), ends(1501, 1502)),
				}
			},
			read: 1502, asked: 4,
		},
		"a rest gives nothing past the content's length": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, 20000, ranged(1000, 3999, "4000"), ends(1000, 21000)),
				}
			},
			read: length, whole: true, asked: 2,
		},
		"nor past the range it names": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1, ranged(1000, 1999, "4000"), ends(1000, 3000)),
					answered(http.StatusPartialContent, -1, ranged(2000, 3999, "4000"), ends(2000, 4000)),
				}
			},
			read: length, whole: true, asked: 3,
		},
		"a rest of another length is not the rest": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, 1000, ranged(1000, 1999, "2000"), ends(1000, 2000)),
				}
			},
			read: 1000, asked: 2,
		},
		"nor one whose range ends past the length": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1, ranged(1000, 4000, "*"), ends(1000, 4001)),
				}
			},
			read: 1000, asked: 2,
		},
		"nor one whose range ends at its own length": {
			length: -1,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1, ranged(1000, 4000, "4000"), ends(1000, 4000)),
				}
			},
			read: 1000, asked: 2,
		},
		"nor one whose range ends before it starts": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1, ranged(1000, 999, "4000"), ends(1000, 4000)),
				}
			},
			read: 1000, asked: 2,
		},
		"nor one whose last byte is no number": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1,
						http.Header{"Content-Range": {"bytes 1000-+3999/4000"}}, ends(1000, 4000)),
				}
			},
			read: 1000, asked: 2,
		},
		"nor one whose length is no number": {
			length: -1,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1, ranged(1000, 3999, "+4000"), ends(1000, 4000)),
				}
			},
			read: 1000, asked: 2,
		},
		"nor one that names no length at all": {
			length: length,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1,
						http.Header{"Content-Range": {"bytes 1000-3999"}}, ends(1000, 4000)),
				}
			},
			read: 1000, asked: 2,
		},
		"a first answer of no length takes the length a rest names": {
			length: -1,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1, ranged(1000, 1999, "4000"), ends(1000, 2000)),
					answered(http.StatusPartialContent, -1, ranged(2000, 3999, "*"), ends(2000, 9000)),
				}
			},
			read: length, whole: true, asked: 3,
		},
		"and a rest that names none is then not the rest": {
			length: -1,
			responses: func() []answer {
				return []answer{
					answered(http.StatusPartialContent, -1, ranged(1000, 3999, "*"), ends(1000, 4000)),
				}
			},
			read: 1000, asked: 2,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			base := &canned{responses: append([]answer{
				answered(http.StatusOK, test.length, tagged(), fails(0, 1000)),
			}, test.responses()...)}

			read, err := through(t, base, quick(3))

			if !bytes.Equal(read, content[:test.read]) {
				t.Fatalf("read %d bytes, which are not the content's first %d", len(read), test.read)
			}

			if test.whole && err != nil || !test.whole && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("the read ended with %v", err)
			}

			if base.given != test.asked {
				t.Fatalf("the base was asked %d times, and not %d", base.given, test.asked)
			}
		})
	}
}

// A position that is no number is not the first byte, of a content that
// failed before any byte either: nothing reads it as byte 0.
func TestARangeOfNoNumberFromTheFirstByte(t *testing.T) {
	t.Parallel()

	for name, span := range map[string]string{
		"a first byte that is no number": "bytes x-3999/4000",
		"a first byte that is none":      "bytes -3999/4000",
		"a last byte that is no number":  "bytes 0-x/4000",
		"a last byte that is none":       "bytes 0-/4000",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			base := &canned{responses: []answer{
				answered(http.StatusOK, 4000, tagged(),
					&held{Reader: bytes.NewReader(nil), fails: io.ErrUnexpectedEOF}),
				answered(http.StatusPartialContent, -1, http.Header{"Content-Range": {span}},
					&held{Reader: bytes.NewReader(content[:4000])}),
			}}

			read, err := through(t, base, quick(1))
			if !errors.Is(err, io.ErrUnexpectedEOF) || len(read) != 0 {
				t.Fatalf("read %d bytes and %v, and not the read's error alone", len(read), err)
			}
		})
	}
}

// The unit of a Content-Range is bytes in any case (RFC 9110, section 14.1:
// "All range unit names are case-insensitive").
func TestTheUnitOfARangeInAnyCase(t *testing.T) {
	t.Parallel()

	for _, unit := range []string{"bytes", "Bytes", "BYTES", "bYtEs"} {
		t.Run(unit, func(t *testing.T) {
			t.Parallel()

			base := &canned{responses: []answer{
				answered(http.StatusOK, 4000, tagged(),
					&held{Reader: bytes.NewReader(content[:1000]), fails: io.ErrUnexpectedEOF}),
				answered(http.StatusPartialContent, -1,
					http.Header{"Etag": {strong}, "Content-Range": {unit + " 1000-3999/4000"}},
					&held{Reader: bytes.NewReader(content[1000:4000])}),
			}}

			read, err := through(t, base, quick(1))
			if err != nil || !bytes.Equal(read, content[:4000]) {
				t.Fatalf("read %d bytes and %v, and not the content's 4000", len(read), err)
			}
		})
	}
}

// The end of a body of no length is kept: the body is not read again.
func TestAnEndWithNoLengthIsKept(t *testing.T) {
	t.Parallel()

	base := &canned{responses: []answer{
		answered(http.StatusOK, -1, tagged(), &held{Reader: bytes.NewReader(content[:2000])}),
	}}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://origin.example/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := resume.NewTransport(base, quick(3)).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	if read, err := io.ReadAll(resp.Body); err != nil || len(read) != 2000 {
		t.Fatalf("read %d bytes and %v", len(read), err)
	}

	if _, again := resp.Body.Read(make([]byte, 1)); again != io.EOF {
		t.Fatalf("a read after the end ended with %v", again)
	}

	if base.given != 1 {
		t.Fatalf("the base was asked %d times", base.given)
	}
}

// What a first body says of its own end, when it is not the content's.
func TestABodyThatEndsWhereItShouldNot(t *testing.T) {
	t.Parallel()

	errTunnel := fmt.Errorf("the tunnel closed: %w", io.EOF)

	for name, test := range map[string]struct {
		first *held
		// length is what the first answer says of its content's.
		length int64
		asked  int
	}{
		"an end before the length it gave is a read that failed": {
			first: &held{Reader: bytes.NewReader(content[:1000])}, length: 2000, asked: 2,
		},
		"an error that wraps io.EOF is a read that failed": {
			first: &held{Reader: bytes.NewReader(content[:1000]), fails: errTunnel}, length: 2000, asked: 2,
		},
		"and so it is with no length": {
			first: &held{Reader: bytes.NewReader(content[:1000]), fails: errTunnel}, length: -1, asked: 2,
		},
		"an end is the end, with no length to hold it to": {
			first: &held{Reader: bytes.NewReader(content[:2000])}, length: -1, asked: 1,
		},
		"every byte of the length is the end, whatever the body says then": {
			first: &held{Reader: bytes.NewReader(content[:2000]), fails: io.ErrUnexpectedEOF}, length: 2000, asked: 1,
		},
		"a body gives nothing past the length": {
			first: &held{Reader: bytes.NewReader(content[:3000])}, length: 2000, asked: 1,
		},
		"a content of no byte ends at once": {
			first: &held{Reader: bytes.NewReader(content[:0]), fails: io.ErrUnexpectedEOF}, length: 0, asked: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			want := int(max(test.length, 2000))
			if test.length == 0 {
				want = 0
			}

			base := &canned{responses: []answer{
				answered(http.StatusOK, test.length, tagged(), test.first),
				answered(http.StatusPartialContent, 1000, ranged(1000, 1999, "2000"),
					&held{Reader: bytes.NewReader(content[1000:2000])}),
			}}

			read, err := through(t, base, quick(3))
			if err != nil || !bytes.Equal(read, content[:want]) {
				t.Fatalf("read %d bytes and %v, and not the content's %d", len(read), err, want)
			}

			if base.given != test.asked {
				t.Fatalf("the base was asked %d times, and not %d", base.given, test.asked)
			}
		})
	}
}

// A body that is given up is closed: the one that failed when the rest
// takes its place, the answer that is not the rest, and the rest that
// comes for a body the caller has closed meanwhile.
func TestABodyGivenUpIsClosed(t *testing.T) {
	t.Parallel()

	rest := ranged(1000, 1999, "2000")

	for name, test := range map[string]struct {
		status      int
		closes      bool
		whole       bool
		firstClosed bool
	}{
		"the one that failed":             {status: http.StatusPartialContent, whole: true, firstClosed: true},
		"the answer that is not the rest": {status: http.StatusOK},
		"the rest of a body closed since": {status: http.StatusPartialContent, closes: true, firstClosed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			first := &held{Reader: bytes.NewReader(content[:1000]), fails: io.ErrUnexpectedEOF}
			second := &held{Reader: bytes.NewReader(content[1000:2000])}

			var resp *http.Response

			base := &canned{
				responses: []answer{
					answered(http.StatusOK, 2000, tagged(), first),
					answered(test.status, 1000, rest, second),
				},
				before: func(nth int) {
					if nth == 1 && test.closes {
						_ = resp.Body.Close()
					}
				},
			}

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://origin.example/", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}

			//nolint:bodyclose // closed below, where the test looks at what that closes
			resp, err = resume.NewTransport(base, quick(3)).RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}

			read, err := io.ReadAll(resp.Body)

			switch {
			case test.whole && (err != nil || !bytes.Equal(read, content[:2000])):
				t.Fatalf("read %d bytes and %v, and not the content", len(read), err)
			case !test.whole && (!errors.Is(err, io.ErrUnexpectedEOF) || len(read) != 1000):
				t.Fatalf("read %d bytes and %v, and not the first 1000 and the read's error", len(read), err)
			}

			if base.given != 2 {
				t.Fatalf("the base was asked %d times", base.given)
			}

			// The body is over, and the caller has yet to close it.
			if base.contexts[1].Err() == nil {
				t.Fatal("the context of the request for the rest is not done")
			}

			if base.contexts[0].Err() != nil {
				t.Fatal("the caller's own context is done")
			}

			want := io.ErrUnexpectedEOF
			if test.whole {
				want = io.EOF
			}

			if _, again := resp.Body.Read(make([]byte, 1)); !errors.Is(again, want) {
				t.Fatalf("a read after that ended with %v", again)
			}

			if first.closed != test.firstClosed {
				t.Fatalf("that the body that failed was closed is %v", first.closed)
			}

			if second.closed == test.whole {
				t.Fatalf("that the second body was closed is %v", second.closed)
			}

			if err = resp.Body.Close(); err != nil {
				t.Fatal(err)
			}

			// And the one the caller was left with, when the caller closes.
			if !first.closed || !second.closed {
				t.Fatalf("after Close, that each body was closed is %v and %v", first.closed, second.closed)
			}
		})
	}
}

// failing is a transport whose n-th request fails with no response, n from
// 0, and which gives the others to its base.
type failing struct {
	http.RoundTripper

	mutex sync.Mutex
	sent  int
	fails map[int]bool
}

var (
	errRefused = errors.New("no connection")
	errEnough  = errors.New("enough")
)

func (f *failing) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mutex.Lock()
	nth := f.sent
	f.sent++
	f.mutex.Unlock()

	if f.fails[nth] {
		return nil, errRefused
	}

	return f.RoundTripper.RoundTrip(req)
}

func TestARequestForTheRestThatFailsCounts(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		retries int
		whole   bool
	}{
		"and is followed by the next":    {retries: 3, whole: true},
		"and is the last when it is one": {retries: 2, whole: false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := serve(t, file(content, tagged(), 1000), file(content, tagged(), -1))

			base := &failing{
				RoundTripper: &http.Transport{DisableKeepAlives: true},
				fails:        map[int]bool{1: true, 2: true},
			}

			from := &http.Client{Transport: resume.NewTransport(base, quick(test.retries))}

			read, err := get(t, from, server.URL, nil)

			switch {
			case test.whole && (err != nil || !bytes.Equal(read, content)):
				t.Fatalf("read %d bytes and %v, and not the content", len(read), err)
			case !test.whole && (!errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, errRefused) || len(read) != 1000):
				t.Fatalf("read %d bytes and %v, and not the first 1000 and the read's error", len(read), err)
			}
		})
	}
}

// The waits are the ones Options name, and no default's: a Backoff below
// the default's, and a MaxBackoff below the Backoff.
func TestTheWaitsAreTheOptions(t *testing.T) {
	t.Parallel()

	for name, options := range map[string]resume.Options{
		"a Backoff":    {Retries: 3, Backoff: time.Millisecond, MaxBackoff: time.Hour},
		"a MaxBackoff": {Retries: 3, Backoff: time.Hour, MaxBackoff: time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cut := file(content, tagged(), 10)
			server := serve(t, []http.HandlerFunc{cut, cut, cut, file(content, tagged(), -1)}...)

			start := time.Now()

			if _, err := get(t, client(options), server.URL, nil); err != nil {
				t.Fatal(err)
			}

			// The default Backoff alone is over two seconds of waits for
			// three requests, and these are of milliseconds.
			if took := time.Since(start); took > 2*time.Second {
				t.Fatalf("three requests for the rest took %v", took)
			}
		})
	}
}

func TestEachRequestForTheRestWaitsFirst(t *testing.T) {
	t.Parallel()

	var (
		mutex sync.Mutex
		times []time.Time
	)

	stamped := func(answer http.HandlerFunc) http.HandlerFunc {
		return func(writer http.ResponseWriter, req *http.Request) {
			mutex.Lock()

			times = append(times, time.Now())
			mutex.Unlock()

			answer(writer, req)
		}
	}

	cut, whole := stamped(file(content, tagged(), 10)), stamped(file(content, tagged(), -1))

	server := serve(t, []http.HandlerFunc{cut, cut, whole}...)

	options := resume.Options{Retries: 2, Backoff: 200 * time.Millisecond, MaxBackoff: time.Second}

	if _, err := get(t, client(options), server.URL, nil); err != nil {
		t.Fatal(err)
	}

	mutex.Lock()
	defer mutex.Unlock()

	if len(times) != 3 {
		t.Fatalf("the server was asked %d times", len(times))
	}

	// Three quarters of the backoff at least, and of its double.
	if first := times[1].Sub(times[0]); first < 150*time.Millisecond {
		t.Fatalf("the first request for the rest came after %v", first)
	}

	if second := times[2].Sub(times[1]); second < 300*time.Millisecond {
		t.Fatalf("the second request for the rest came after %v", second)
	}
}

func TestAContextThatEndsDuringTheWait(t *testing.T) {
	t.Parallel()

	server := serve(t, file(content, tagged(), 1000))

	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	options := resume.Options{Retries: 3, Backoff: time.Hour, MaxBackoff: time.Hour}

	resp, err := client(options).Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	time.AfterFunc(100*time.Millisecond, func() { cancel(errEnough) })

	read, err := io.ReadAll(resp.Body)
	if !errors.Is(err, errEnough) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("the read ended with %v, and not with the context's cause and the read's error", err)
	}

	if len(read) != 1000 {
		t.Fatalf("read %d bytes", len(read))
	}

	if got := len(server.requests()); got != 1 {
		t.Fatalf("the server was asked %d times", got)
	}

	// And nothing more is asked of a body that failed.
	if _, again := resp.Body.Read(make([]byte, 1)); !errors.Is(again, errEnough) {
		t.Fatalf("a read after that ended with %v", again)
	}
}

func TestClosingTheBodyEndsTheWait(t *testing.T) {
	t.Parallel()

	server := serve(t, file(content, tagged(), 1000))

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	options := resume.Options{Retries: 3, Backoff: time.Hour, MaxBackoff: time.Hour}

	resp, err := client(options).Do(req)
	if err != nil {
		t.Fatal(err)
	}

	time.AfterFunc(100*time.Millisecond, func() { _ = resp.Body.Close() })

	done := make(chan error, 1)

	go func() {
		_, readErr := io.ReadAll(resp.Body)
		done <- readErr
	}()

	select {
	case err = <-done:
		if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.Canceled) {
			t.Fatalf("the read ended with %v, and not with the read's own error", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the read still waits, ten seconds after the body was closed")
	}

	if got := len(server.requests()); got != 1 {
		t.Fatalf("the server was asked %d times", got)
	}
}

// Each response that is not carried on: its read fails as the base's does,
// and the server is asked once.
func TestWhatIsNotCarriedOn(t *testing.T) {
	t.Parallel()

	zipped := func(writer http.ResponseWriter, _ *http.Request) {
		var packed bytes.Buffer

		packer := gzip.NewWriter(&packed)
		_, _ = packer.Write(content)
		_ = packer.Close()

		writer.Header().Set("ETag", strong)
		writer.Header().Set("Content-Encoding", "gzip")
		writer.Header().Set("Content-Length", strconv.Itoa(packed.Len()))
		_, _ = writer.Write(packed.Bytes()[:packed.Len()/2])
		_ = http.NewResponseController(writer).Flush()

		panic(http.ErrAbortHandler)
	}

	trailed := func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("ETag", strong)
		writer.Header().Set("Trailer", "X-Sum")
		_, _ = writer.Write(content[:1000])
		_ = http.NewResponseController(writer).Flush()

		panic(http.ErrAbortHandler)
	}

	status := func(writer http.ResponseWriter, req *http.Request) {
		writer.Header().Set("ETag", strong)
		writer.Header().Set("Content-Length", strconv.Itoa(len(content)))
		writer.WriteHeader(http.StatusNotFound)
		file(content, nil, 1000)(discarding{writer}, req)
	}

	for name, test := range map[string]struct {
		answer  http.HandlerFunc
		options resume.Options
		edit    func(*http.Request)
	}{
		"a weak ETag":                {answer: file(content, http.Header{"Etag": {`W/"v1"`}}, 1000)},
		"an ETag in no quotes":       {answer: file(content, http.Header{"Etag": {"v1"}}, 1000)},
		"an ETag of one quote":       {answer: file(content, http.Header{"Etag": {`"`}}, 1000)},
		"an ETag that is not closed": {answer: file(content, http.Header{"Etag": {`"v1`}}, 1000)},
		"no validator":               {answer: file(content, http.Header{}, 1000)},
		"a Last-Modified that is the Date": {
			answer: file(content, http.Header{"Last-Modified": {modified}, "Date": {modified}}, 1000),
		},
		"a Last-Modified after the Date": {
			answer: file(content, http.Header{"Last-Modified": {later}, "Date": {modified}}, 1000),
		},
		"a Last-Modified that is no date": {
			answer: file(content, http.Header{"Last-Modified": {"yesterday"}, "Date": {later}}, 1000),
		},
		"a Date that is no date": {
			answer: file(content, http.Header{"Last-Modified": {modified}, "Date": {"today"}}, 1000),
		},
		"a strong Last-Modified beside a weak ETag": {
			answer: file(content, http.Header{"Etag": {`W/"v1"`}, "Last-Modified": {modified}, "Date": {later}}, 1000),
		},
		"a server that serves no range": {
			answer: file(content, http.Header{"Etag": {strong}, "Accept-Ranges": {"NONE"}}, 1000),
		},
		"a response net/http uncompressed": {answer: zipped},
		"a response with a trailer":        {answer: trailed},
		"another status":                   {answer: status},
		"the zero Options":                 {answer: file(content, tagged(), 1000), options: resume.Options{}},
		"a request for a range": {
			answer: file(content, tagged(), 1000),
			edit:   func(req *http.Request) { req.Header.Set("Range", "bytes=0-") },
		},
		"a request with an If-Range": {
			answer: file(content, tagged(), 1000),
			edit:   func(req *http.Request) { req.Header.Set("If-Range", `"v0"`) },
		},
		"a request with a body": {
			answer: file(content, tagged(), 1000),
			edit:   func(req *http.Request) { req.Body = io.NopCloser(strings.NewReader("a body")) },
		},
		"another method": {
			answer: file(content, tagged(), 1000),
			edit:   func(req *http.Request) { req.Method = http.MethodPost },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			options := test.options
			if name != "the zero Options" {
				options = quick(3)
			}

			server := serve(t, test.answer, file(content, tagged(), -1))

			if _, err := get(t, client(options), server.URL, test.edit); err == nil {
				t.Fatal("the read did not fail")
			}

			if got := server.requests(); len(got) != 1 {
				t.Fatalf("the server was asked %d times: %v", len(got), got)
			}
		})
	}
}

// discarding is a writer whose status is written already.
type discarding struct{ http.ResponseWriter }

func (discarding) WriteHeader(int) {}

func (d discarding) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// A content net/http did not uncompress, since the caller asked for the
// encoding itself, is carried on as any: its bytes are the ones a range
// counts.
func TestAnEncodingTheCallerAskedFor(t *testing.T) {
	t.Parallel()

	header := http.Header{"Etag": {strong}, "Content-Encoding": {"gzip"}}
	server := serve(t, file(content, header, 1000), file(content, header, -1))

	read, err := get(t, client(quick(1)), server.URL, func(req *http.Request) {
		req.Header.Set("Accept-Encoding", "gzip")
	})
	if err != nil || !bytes.Equal(read, content) {
		t.Fatalf("read %d bytes and %v, and not the content as the server sent it", len(read), err)
	}
}

// A first answer that gives no length, as net/http sends one that is
// flushed before its end, is carried on by a rest that names the length.
func TestAFirstAnswerOfNoLength(t *testing.T) {
	t.Parallel()

	flushed := func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("ETag", strong)
		_, _ = writer.Write(content[:1000])
		_ = http.NewResponseController(writer).Flush()

		panic(http.ErrAbortHandler)
	}

	server := serve(t, flushed, file(content, tagged(), -1))

	read, err := get(t, client(quick(1)), server.URL, nil)
	if err != nil || !bytes.Equal(read, content) {
		t.Fatalf("read %d bytes and %v, and not the content", len(read), err)
	}
}

// refusing is a transport whose first answer is a body that fails at once,
// and that fails every request after it.
type refusing struct{}

func (refusing) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Range") != "" {
		return nil, errRefused
	}

	return &http.Response{
		StatusCode: http.StatusOK, ContentLength: 2000, Header: tagged(), Request: req,
		Body: &held{Reader: bytes.NewReader(nil), fails: io.ErrUnexpectedEOF},
	}, nil
}

// The caller's request is the caller's again once the body is closed, with
// a Read still in flight: under the race detector, a request for the rest
// made of the caller's own would be read while the caller writes to it.
func TestTheCallersRequestIsItsOwnOnceTheBodyIsClosed(t *testing.T) {
	t.Parallel()

	options := resume.Options{Retries: 1 << 30, Backoff: time.Nanosecond, MaxBackoff: time.Nanosecond}
	transport := resume.NewTransport(refusing{}, options)

	for range 4000 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://origin.example/", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}

		//nolint:bodyclose // closed below, while it is read
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}

		done := make(chan struct{})

		go func() {
			defer close(done)

			_, _ = io.ReadAll(resp.Body)
		}()

		_ = resp.Body.Close()

		req.Header.Set("X-Mine", "again")
		req.URL.RawQuery = "mine=again"

		<-done
	}
}

// A server that goes silent in the middle of a body fails the read of an
// xhttp transport, and that body is carried on as one whose connection
// dropped.
func TestAServerGoneSilent(t *testing.T) {
	t.Parallel()

	silent := func(writer http.ResponseWriter, req *http.Request) {
		writer.Header().Set("ETag", strong)
		writer.Header().Set("Content-Length", strconv.Itoa(len(content)))
		_, _ = writer.Write(content[:1000])
		_ = http.NewResponseController(writer).Flush()

		<-req.Context().Done()
	}

	server := serve(t, silent, file(content, tagged(), -1))

	base := xhttp.NewTransport(xhttp.Config{Cleartext: true, StallTimeout: 200 * time.Millisecond})
	from := &http.Client{Transport: resume.NewTransport(base, quick(1))}

	read, err := get(t, from, server.URL, nil)
	if err != nil || !bytes.Equal(read, content) {
		t.Fatalf("read %d bytes and %v, and not the content", len(read), err)
	}

	want := []asked{{http.MethodGet, "/", "", ""}, {http.MethodGet, "/", "bytes=1000-", strong}}
	if got := server.requests(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the server was asked\n%v\nand not\n%v", got, want)
	}
}

// And with no resuming, that read fails: the test above is of this package.
func TestAServerGoneSilentIsAnErrorOfTheBases(t *testing.T) {
	t.Parallel()

	server := serve(t, func(writer http.ResponseWriter, req *http.Request) {
		writer.Header().Set("ETag", strong)
		writer.Header().Set("Content-Length", strconv.Itoa(len(content)))
		_, _ = writer.Write(content[:1000])
		_ = http.NewResponseController(writer).Flush()

		<-req.Context().Done()
	})

	base := xhttp.NewTransport(xhttp.Config{Cleartext: true, StallTimeout: 200 * time.Millisecond})
	from := &http.Client{Transport: resume.NewTransport(base, resume.Options{})}

	if _, err := get(t, from, server.URL, nil); !errors.Is(err, xhttp.ErrStalled) {
		t.Fatalf("the read ended with %v", err)
	}
}

// Under it, a retrying transport waits out an answer worth waiting out.
func TestOverRetries(t *testing.T) {
	t.Parallel()

	busy := func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusServiceUnavailable)
	}

	server := serve(t, []http.HandlerFunc{
		file(content, tagged(), 1000), busy, busy, file(content, tagged(), -1),
	}...)

	base := retry.NewTransport(&http.Transport{DisableKeepAlives: true}, retry.Options{
		Retries: 3, Backoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond,
	})

	from := &http.Client{Transport: resume.NewTransport(base, quick(1))}

	read, err := get(t, from, server.URL, nil)
	if err != nil || !bytes.Equal(read, content) {
		t.Fatalf("read %d bytes and %v, and not the content", len(read), err)
	}

	if got := len(server.requests()); got != 4 {
		t.Fatalf("the server was asked %d times", got)
	}
}

// records keeps the records of one test, which it finds by their context.
type records struct {
	slog.Handler

	mutex sync.Mutex
	kept  []string
}

type marked struct{}

func (*records) Enabled(context.Context, slog.Level) bool { return true }

func (r *records) Handle(ctx context.Context, record slog.Record) error {
	if ctx.Value(marked{}) == nil {
		return nil
	}

	line := record.Level.String() + " " + record.Message

	record.Attrs(func(attr slog.Attr) bool {
		line += " " + attr.String()

		return true
	})

	r.mutex.Lock()
	r.kept = append(r.kept, line)
	r.mutex.Unlock()

	return nil
}

// recorded sets the default logger to one that keeps the records of the
// context it returns, until the test ends.
func recorded(t *testing.T) (*records, context.Context) {
	t.Helper()

	kept := &records{}

	before := slog.Default()

	slog.SetDefault(slog.New(kept))

	t.Cleanup(func() { slog.SetDefault(before) })

	return kept, context.WithValue(t.Context(), marked{}, true)
}

// A body that was closed, and one whose context is done, are asked nothing
// more when a read of theirs fails: no request, and no record of one.
//
//nolint:paralleltest // it sets the default logger
func TestABodyThatIsOverAsksForNothing(t *testing.T) {
	kept, marking := recorded(t)

	waiting := func(writer http.ResponseWriter, req *http.Request) {
		writer.Header().Set("ETag", strong)
		writer.Header().Set("Content-Length", strconv.Itoa(len(content)))
		_, _ = writer.Write(content[:1000])
		_ = http.NewResponseController(writer).Flush()

		<-req.Context().Done()
	}

	for name, end := range map[string]func(cancel context.CancelFunc, body io.Closer){
		"closed":            func(_ context.CancelFunc, body io.Closer) { _ = body.Close() },
		"a context is done": func(cancel context.CancelFunc, _ io.Closer) { cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			server := serve(t, waiting, file(content, tagged(), -1))

			ctx, cancel := context.WithCancel(marking)
			defer cancel()

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}

			resp, err := client(quick(3)).Do(req)
			if err != nil {
				t.Fatal(err)
			}

			defer func() { _ = resp.Body.Close() }()

			if _, err = io.ReadFull(resp.Body, make([]byte, 1000)); err != nil {
				t.Fatal(err)
			}

			end(cancel, resp.Body)

			if _, err = io.ReadAll(resp.Body); err == nil {
				t.Fatal("the read did not fail")
			}

			if got := len(server.requests()); got != 1 {
				t.Fatalf("the server was asked %d times", got)
			}

			kept.mutex.Lock()
			defer kept.mutex.Unlock()

			if len(kept.kept) != 0 {
				t.Fatalf("there are records: %v", kept.kept)
			}
		})
	}
}

//nolint:paralleltest // it sets the default logger
func TestARequestForTheRestIsARecord(t *testing.T) {
	kept, ctx := recorded(t)

	server := serve(t, file(content, tagged(), 1000), file(content, tagged(), -1))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/a/path?token=secret", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client(quick(1)).Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	if _, err = io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}

	kept.mutex.Lock()
	defer kept.mutex.Unlock()

	if len(kept.kept) != 1 {
		t.Fatalf("there are %d records: %v", len(kept.kept), kept.kept)
	}

	line := kept.kept[0]

	for _, part := range []string{
		"DEBUG ", "method=GET", "host=" + strings.TrimPrefix(server.URL, "http://"),
		"offset=1000", "retry=1", "unexpected EOF",
	} {
		if !strings.Contains(line, part) {
			t.Errorf("the record has no %q: %s", part, line)
		}
	}

	for _, part := range []string{"/a/path", "secret"} {
		if strings.Contains(line, part) {
			t.Errorf("the record has %q: %s", part, line)
		}
	}
}

// What ends a body that could have been carried on is a record too: the
// request for the rest that failed, with its error, and the answer that is
// not the rest, with its status.
//
//nolint:paralleltest // it sets the default logger
func TestWhatIsNotTheRestIsARecord(t *testing.T) {
	kept, ctx := recorded(t)

	server := serve(t, file(content, tagged(), 1000), func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusTeapot)
	})

	base := &failing{RoundTripper: &http.Transport{DisableKeepAlives: true}, fails: map[int]bool{1: true}}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/a/path?token=secret", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := (&http.Client{Transport: resume.NewTransport(base, quick(3))}).Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	if _, err = io.Copy(io.Discard, resp.Body); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("the read ended with %v", err)
	}

	kept.mutex.Lock()
	defer kept.mutex.Unlock()

	host := "host=" + strings.TrimPrefix(server.URL, "http://")

	want := [][]string{
		{"DEBUG resuming an HTTP response's body", "method=GET", host, "offset=1000", "retry=1"},
		{
			"DEBUG a request for the rest of an HTTP response's body failed",
			"method=GET",
			host,
			"offset=1000",
			"no connection",
		},
		{"DEBUG resuming an HTTP response's body", "method=GET", host, "offset=1000", "retry=2"},
		{"DEBUG an HTTP response's body is not carried on", "method=GET", host, "offset=1000", "status=418"},
	}

	if len(kept.kept) != len(want) {
		t.Fatalf("there are %d records: %v", len(kept.kept), kept.kept)
	}

	for index, parts := range want {
		for _, part := range parts {
			if !strings.Contains(kept.kept[index], part) {
				t.Errorf("record %d has no %q: %s", index, part, kept.kept[index])
			}
		}

		for _, part := range []string{"/a/path", "secret"} {
			if strings.Contains(kept.kept[index], part) {
				t.Errorf("record %d has %q: %s", index, part, kept.kept[index])
			}
		}
	}
}

func TestWhatNewTransportRefuses(t *testing.T) {
	t.Parallel()

	for name, make := range map[string]func(){
		"no base":               func() { resume.NewTransport(nil, resume.Options{}) },
		"negative Retries":      func() { resume.NewTransport(http.DefaultTransport, resume.Options{Retries: -1}) },
		"a negative Backoff":    func() { resume.NewTransport(http.DefaultTransport, resume.Options{Backoff: -1}) },
		"a negative MaxBackoff": func() { resume.NewTransport(http.DefaultTransport, resume.Options{MaxBackoff: -1}) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Fatal("it did not panic")
				}
			}()

			make()
		})
	}
}

// idle counts the calls to close a base's idle connections.
type idle struct {
	http.RoundTripper

	closed int
}

func (i *idle) CloseIdleConnections() { i.closed++ }

func TestIdleConnectionsAreTheBases(t *testing.T) {
	t.Parallel()

	base := &idle{RoundTripper: http.DefaultTransport}

	(&http.Client{Transport: resume.NewTransport(base, quick(1))}).CloseIdleConnections()

	if base.closed != 1 {
		t.Fatalf("the base was asked %d times", base.closed)
	}

	// A base with no such method is left alone.
	plain := resume.NewTransport(struct{ http.RoundTripper }{http.DefaultTransport}, quick(1))
	(&http.Client{Transport: plain}).CloseIdleConnections()
}
