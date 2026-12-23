package xhttp_test

// The contract, from ErrHandshakeInterrupted's doc: "the error of a TLS
// handshake that did not end, when it is the connection that ended it, or
// time, and neither side's TLS: the connection was closed or reset in the
// middle of it, or it did not end in the ten seconds one is given", with
// "what ended the handshake [...] in the chain"; "one the caller's own
// context ended is not in it, nor is a connection that was never made". It
// is of a handshake, and so not of a request that fails on a connection it
// has (net/http/httptrace, GotConn: "called after a successful connection
// is obtained"), nor of a handshake either side's TLS ended, which is
// ErrHandshakeRefused. That holds of every connection: the ones net/http
// makes for a transport, the ones this package makes for a transport that
// has an Identity, the ones of a Dialer, and the one UnverifiedFingerprint
// reads a certificate over. A trace of the caller's is told what ended the
// handshake, the same of every connection: the error of the handshake
// (net/http/httptrace, TLSHandshakeDone: "a non-nil error on handshake
// failure"), which the error returned has in its chain. The ten seconds
// are in handshake_timeout_test.go.

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

// shaking is each way this package makes a TLS handshake with the server at
// an address, and the error it ends in.
func shaking(t *testing.T) map[string]func(ctx context.Context, address string) error {
	t.Helper()

	authority, _ := vouching(t)
	certificate, _ := client(t, authority, tomorrow())
	_, roots := rooted(t, nil)

	return map[string]func(ctx context.Context, address string) error{
		"a transport": func(ctx context.Context, address string) error {
			_, err := get(ctx, t, xhttp.NewClient(xhttp.Config{}), "https://"+address)

			return err
		},
		"a transport that has an identity": func(ctx context.Context, address string) error {
			_, err := get(ctx, t, xhttp.NewClient(xhttp.Config{Identity: always(certificate)}), "https://"+address)

			return err
		},
		"a dialer": func(ctx context.Context, address string) error {
			conn, err := xhttp.NewDialer(xhttp.Config{Roots: roots}).DialContext(ctx, "tcp", address)
			if conn != nil {
				_ = conn.Close()
			}

			return err
		},
		"a fingerprint": func(ctx context.Context, address string) error {
			_, err := xhttp.UnverifiedFingerprint(ctx, address)

			return err
		},
	}
}

// hello reads the record that carries a ClientHello: five bytes, the last
// two its length.
func hello(conn net.Conn) bool {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return false
	}

	_, err := io.CopyN(io.Discard, conn, int64(header[3])<<8|int64(header[4]))

	return err == nil
}

// traced is ctx with a trace that keeps what each handshake ended in.
func traced(ctx context.Context) (context.Context, func() []error) {
	var (
		lock sync.Mutex
		told []error
	)

	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			lock.Lock()
			defer lock.Unlock()

			told = append(told, err)
		},
	})

	return ctx, func() []error {
		lock.Lock()
		defer lock.Unlock()

		return append([]error(nil), told...)
	}
}

func TestAHandshakeTheConnectionEndsIsInterrupted(t *testing.T) {
	t.Parallel()

	servers := map[string]struct {
		answer func(net.Conn)
		// What the connection ended in, where every system says the same.
		cause error
	}{
		"ends the connection on the hello": {func(conn net.Conn) { hello(conn) }, io.EOF},
		// With the hello unread, which resets the connection.
		"resets the connection on the hello": {func(conn net.Conn) { _, _ = conn.Read(make([]byte, 1)) }, nil},
		// A record of TLS 1.2 that is cut after three bytes.
		"ends the connection in the middle of its answer": {func(conn net.Conn) {
			if hello(conn) {
				_, _ = conn.Write([]byte{0x16, 0x03, 0x03})
			}
		}, io.ErrUnexpectedEOF},
	}

	for way, shake := range shaking(t) {
		for name, server := range servers {
			t.Run(way+", and a server that "+name, func(t *testing.T) {
				t.Parallel()

				ctx, told := traced(t.Context())

				err := shake(ctx, answeringEachConnection(t, server.answer))

				if !errors.Is(err, xhttp.ErrHandshakeInterrupted) {
					t.Fatalf("%v, want ErrHandshakeInterrupted", err)
				}

				if errors.Is(err, xhttp.ErrHandshakeRefused) {
					t.Errorf("%v is a refusal, of a server that said nothing", err)
				}

				if server.cause != nil &&
					(!errors.Is(err, server.cause) || !strings.Contains(err.Error(), server.cause.Error())) {
					t.Errorf(
						"%v does not have what ended the handshake, %v, in its chain and in its words",
						err,
						server.cause,
					)
				}

				if said := strings.Count(err.Error(), xhttp.ErrHandshakeInterrupted.Error()); said != 1 {
					t.Errorf("%v says that the handshake was cut short %d times, want once", err, said)
				}

				if timed, found := errors.AsType[net.Error](err); found && timed.Timeout() {
					t.Errorf("%v is a timeout, of a handshake that did not wait", err)
				}

				// A fingerprint is read with no trace.
				traces := told()
				if want := map[bool]int{true: 0, false: 1}[way == "a fingerprint"]; len(traces) != want {
					t.Fatalf("the caller's trace was told of %d handshakes, want %d", len(traces), want)
				}

				for _, one := range traces {
					if one == nil || !errors.Is(err, one) || errors.Is(one, xhttp.ErrHandshakeInterrupted) {
						t.Errorf("the caller's trace was told %v, want what ended the handshake of %v", one, err)
					}
				}
			})
		}
	}
}

func TestAHandshakeItsCallerEndsIsNotInterrupted(t *testing.T) {
	t.Parallel()

	for way, shake := range shaking(t) {
		t.Run(way+", and a deadline", func(t *testing.T) {
			t.Parallel()

			// Takes the connection and never answers the hello.
			silent := answeringEachConnection(t, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) })

			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()

			err := shake(ctx, silent)
			if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, xhttp.ErrHandshakeInterrupted) {
				t.Errorf("%v, want the deadline's error and no ErrHandshakeInterrupted", err)
			}
		})

		t.Run(way+", and a cancellation", func(t *testing.T) {
			t.Parallel()

			// A context that ends when the server has the first byte of the
			// ClientHello, and never answers it: the middle of a handshake.
			ctx, leave := context.WithCancel(t.Context())
			defer leave()

			silent := answeringEachConnection(t, func(conn net.Conn) {
				_, _ = conn.Read(make([]byte, 1))

				leave()

				_, _ = io.Copy(io.Discard, conn)
			})

			err := shake(ctx, silent)
			if !errors.Is(err, context.Canceled) || errors.Is(err, xhttp.ErrHandshakeInterrupted) {
				t.Errorf("%v, want the cancellation's error and no ErrHandshakeInterrupted", err)
			}
		})
	}
}

func TestWhatIsNoInterruptedHandshake(t *testing.T) {
	t.Parallel()

	plain := httptest.NewServer(http.HandlerFunc(ok))
	t.Cleanup(plain.Close)

	certificate, roots := rooted(t, nil)

	// Completes the handshake, takes the request, and hangs up on it.
	leaving := answeringEachConnection(t, func(conn net.Conn) {
		secured := tls.Server(conn, presents(certificate))
		defer func() { _ = secured.Close() }()

		_, _ = http.ReadRequest(bufio.NewReader(secured))
	})

	for way, shake := range shaking(t) {
		t.Run(way+", and a connection that cannot be made", func(t *testing.T) {
			t.Parallel()

			// Port 0 is no port a server has, and a connection to it fails
			// at once on every system.
			err := shake(t.Context(), "127.0.0.1:0")
			if err == nil || errors.Is(err, xhttp.ErrHandshakeInterrupted) {
				t.Errorf("%v, want an error that is no ErrHandshakeInterrupted", err)
			}
		})

		t.Run(way+", and a server that does not speak TLS", func(t *testing.T) {
			t.Parallel()

			err := shake(t.Context(), strings.TrimPrefix(plain.URL, "http://"))
			if !errors.Is(err, xhttp.ErrHandshakeRefused) || errors.Is(err, xhttp.ErrHandshakeInterrupted) {
				t.Errorf("%v, want ErrHandshakeRefused and no ErrHandshakeInterrupted", err)
			}
		})
	}

	t.Run("a server that hangs up once the handshake is done", func(t *testing.T) {
		t.Parallel()

		_, err := get(t.Context(), t, xhttp.NewClient(xhttp.Config{Roots: roots}), "https://"+leaving)
		if !errors.Is(err, io.EOF) || errors.Is(err, xhttp.ErrHandshakeInterrupted) {
			t.Errorf("%v, want the connection's end and no ErrHandshakeInterrupted", err)
		}
	})
}

// TestARequestThatFailsOnItsConnectionIsNotItsHandshake: net/http dials for a
// request that finds no connection idle, and gives it the first there is:
// one another request frees, while the dial goes on. The handshake of that
// dial then fails for nobody, and the request fails on the connection it
// has, each as the same EOF.
func TestARequestThatFailsOnItsConnectionIsNotItsHandshake(t *testing.T) {
	t.Parallel()

	certificate, roots := rooted(t, nil)

	var (
		connections atomic.Int32
		// Closed in turn: the first request is on the first connection; the
		// second connection has its hello; the second request is on the
		// first connection; the second connection's handshake has failed.
		first, dialed, second, failed = make(
			chan struct{},
		), make(
			chan struct{},
		), make(
			chan struct{},
		), make(
			chan struct{},
		)
	)

	address := answeringEachConnection(t, func(conn net.Conn) {
		if connections.Add(1) != 1 {
			if hello(conn) {
				close(dialed)
				<-second
			}

			return
		}

		secured := tls.Server(conn, presents(certificate))
		defer func() { _ = secured.Close() }()

		requests := bufio.NewReader(secured)
		if _, err := http.ReadRequest(requests); err != nil {
			return
		}

		close(first)
		<-dialed

		if _, err := io.WriteString(secured, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
			return
		}

		if _, err := http.ReadRequest(requests); err != nil {
			return
		}

		close(second)
		<-failed
	})

	made := xhttp.NewClient(xhttp.Config{Roots: roots})

	answered := make(chan error, 1)

	go func() {
		_, err := get(t.Context(), t, made, "https://"+address)
		answered <- err
	}()

	select {
	case <-first:
	case err := <-answered:
		t.Fatalf("the first request ended before the server had it: %v", err)
	}

	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err != nil {
				close(failed)
			}
		},
	})

	// A POST, which net/http does not send a second time by itself.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+address, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := made.Do(req)
	if err == nil {
		_ = resp.Body.Close()

		t.Fatal("the second request was answered, by a server that hung up on it")
	}

	if first := <-answered; first != nil {
		t.Fatalf("the first request: %v", first)
	}

	select {
	case <-failed:
	default:
		t.Fatalf("no handshake failed for the second request, which ended in %v: not the case this test is of", err)
	}

	if !errors.Is(err, io.EOF) || errors.Is(err, xhttp.ErrHandshakeInterrupted) {
		t.Errorf("%v, want the connection's end and no ErrHandshakeInterrupted", err)
	}
}

// TestAHandshakeOfNetHTTPsSecondAttemptIsInterrupted: net/http sends a request
// again by itself when the connection it reused turns out closed. The
// request had a connection, then, and has none when the handshake of the
// next is cut short.
func TestAHandshakeOfNetHTTPsSecondAttemptIsInterrupted(t *testing.T) {
	t.Parallel()

	certificate, roots := rooted(t, nil)

	var connections atomic.Int32

	address := answeringEachConnection(t, func(conn net.Conn) {
		if connections.Add(1) != 1 {
			hello(conn)

			return
		}

		secured := tls.Server(conn, presents(certificate))
		defer func() { _ = secured.Close() }()

		requests := bufio.NewReader(secured)
		if _, err := http.ReadRequest(requests); err != nil {
			return
		}

		if _, err := io.WriteString(secured, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
			return
		}

		// The second request, which is hung up on.
		_, _ = http.ReadRequest(requests)
	})

	made := xhttp.NewClient(xhttp.Config{Roots: roots})

	if status, err := get(t.Context(), t, made, "https://"+address); err != nil || status != http.StatusOK {
		t.Fatalf("the first request: %d, %v", status, err)
	}

	_, err := get(t.Context(), t, made, "https://"+address)

	if dialed := connections.Load(); dialed != 2 {
		t.Fatalf("the server had %d connections, want the one net/http reused and the one it made next", dialed)
	}

	if !errors.Is(err, xhttp.ErrHandshakeInterrupted) {
		t.Errorf("%v, want ErrHandshakeInterrupted", err)
	}
}
