package xhttp_test

// The contract, from the package doc's "waits 30 seconds for a connection
// and 10 for the TLS handshake" and from net's Error ("Timeout() bool //
// Is the error a timeout?"): a handshake the server never answers ends
// after its ten seconds in an error that is a timeout, that says it was
// the TLS handshake, and that is not the error of the caller's context,
// which has not ended. That holds of every connection: the ones net/http
// makes for a transport, the ones this package makes for a transport that
// has an Identity, the ones of a Dialer, and the one UnverifiedFingerprint
// reads a certificate over. A trace of the caller's is told the same
// error (net/http/httptrace, TLSHandshakeDone: "called after the TLS
// handshake with either the successful handshake's connection state, or a
// non-nil error on handshake failure"). Each case takes those ten seconds.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

func TestAHandshakeOutOfItsTimeIsNotTheCallersDeadline(t *testing.T) {
	t.Parallel()

	authority, _ := vouching(t)
	certificate, _ := client(t, authority, tomorrow())
	_, roots := rooted(t, nil)

	for name, shake := range map[string]func(ctx context.Context, silent string) error{
		"a transport": func(ctx context.Context, silent string) error {
			_, err := get(ctx, t, xhttp.NewClient(xhttp.Config{}), "https://"+silent)

			return err
		},
		"a transport that has an identity": func(ctx context.Context, silent string) error {
			_, err := get(ctx, t, xhttp.NewClient(xhttp.Config{Identity: always(certificate)}), "https://"+silent)

			return err
		},
		"a dialer": func(ctx context.Context, silent string) error {
			conn, err := xhttp.NewDialer(xhttp.Config{Roots: roots}).DialContext(ctx, "tcp", silent)
			if conn != nil {
				_ = conn.Close()
			}

			return err
		},
		"a fingerprint": func(ctx context.Context, silent string) error {
			_, err := xhttp.UnverifiedFingerprint(ctx, silent)

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Takes the connection and never answers the hello.
			silent := answeringEachConnection(t, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) })

			// A deadline of the caller's own, well past the handshake's.
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()

			var (
				lock   sync.Mutex
				traced []error
			)

			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
					lock.Lock()
					defer lock.Unlock()

					traced = append(traced, err)
				},
			})

			started := time.Now()

			err := shake(ctx, silent)

			if took := time.Since(started); took < 9*time.Second || took > 25*time.Second {
				t.Errorf("the handshake was given up after %v, want the ten seconds one is given", took)
			}

			if ctx.Err() != nil {
				t.Fatalf("the caller's context ended: %v", ctx.Err())
			}

			timeout, timed := errors.AsType[net.Error](err)
			if !timed || !timeout.Timeout() {
				t.Errorf("%v, want a timeout", err)
			}

			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				t.Errorf("%v is the error of a context, and the caller's has not ended", err)
			}

			if err == nil || !strings.Contains(err.Error(), "TLS handshake") {
				t.Errorf("%v does not say that it was the TLS handshake", err)
			}

			if errors.Is(err, xhttp.ErrHandshakeRefused) {
				t.Errorf("%v is a refusal, of a server that refused nothing", err)
			}

			lock.Lock()
			defer lock.Unlock()

			// A fingerprint is read with no trace.
			if want := map[bool]int{true: 0, false: 1}[name == "a fingerprint"]; len(traced) != want {
				t.Fatalf("the caller's trace was told of %d handshakes, want %d", len(traced), want)
			}

			for _, told := range traced {
				if told == nil || !errors.Is(err, told) {
					t.Errorf("the caller's trace was told %v, want the error returned, %v", told, err)
				}
			}
		})
	}
}
