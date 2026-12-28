package xhttp_test

// The contract, from the package doc's "gives a proxy 20 seconds, from the
// connection to it, for the one it opens to the server": a proxy that
// answers nothing fails the request with ErrStalled, lets go of the place
// its connection had among those of a host, and leaves a connection that
// was opened in time to the requests it carries, however long they take.
// The time is the package's own, and a case that waits for it to pass takes
// those 20 seconds. None is held to an upper one but the context's, which
// is there to end a wait that has no end.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

const (
	// passing is longer than a proxy is given.
	passing = 22 * time.Second
	// guard is longer than any wait here that ends.
	guard = 2 * time.Minute
)

// relay is a proxy that answers, once told to, and until then takes its
// connections and reads what they send.
type relay struct {
	address *url.URL
	// reached has one value for each connection that sent something.
	reached chan struct{}
	// left has one value for each connection the client closed.
	left chan struct{}
	// opened counts the connections it opened to a server.
	opened atomic.Int32

	answers atomic.Bool
	// late, when set, holds the answer to a connection until it is closed.
	late chan struct{}
}

// relaying starts a relay of the scheme: socks5, http, or https with the
// certificate given.
func relaying(t *testing.T, scheme string, certificate *tls.Certificate) *relay {
	t.Helper()

	const many = 1000

	proxy := &relay{reached: make(chan struct{}, many), left: make(chan struct{}, many)}

	address := answeringEachConnection(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Time{})

		if certificate != nil {
			conn = tls.Server(conn, &tls.Config{
				MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*certificate},
			})
		}

		proxy.serve(conn, scheme == "socks5")

		proxy.left <- struct{}{}
	})

	proxy.address = &url.URL{Scheme: scheme, Host: address}

	return proxy
}

// serve is one connection, to its end.
func (p *relay) serve(conn net.Conn, socks bool) {
	from := bufio.NewReader(conn)

	if _, err := from.Peek(1); err != nil {
		return
	}

	answers := p.answers.Load()

	p.reached <- struct{}{}

	if !answers {
		_, _ = io.Copy(io.Discard, from)

		return
	}

	if p.late != nil {
		<-p.late
	}

	asked := tunnelAsked
	if socks {
		asked = socksAsked
	}

	target, ready := asked(from, conn)
	if target == "" {
		return
	}

	server, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", target)
	if err != nil {
		return
	}

	p.opened.Add(1)

	defer func() { _ = server.Close() }()

	if _, err = conn.Write([]byte(ready)); err != nil {
		return
	}

	go func() {
		_, _ = io.Copy(conn, server)
		_ = conn.Close()
	}()

	_, _ = io.Copy(server, from)
}

// tunnelAsked reads a CONNECT, and returns the server it asks for and what
// says that it is connected to.
func tunnelAsked(from *bufio.Reader, _ io.Writer) (target, ready string) {
	req, err := http.ReadRequest(from)
	if err != nil || req.Method != http.MethodConnect {
		return "", ""
	}

	return req.Host, "HTTP/1.1 200 OK\r\n\r\n"
}

// socksAsked is the same of SOCKS5 (RFC 1928), with no authentication and
// for a server at an IPv4 address.
func socksAsked(from *bufio.Reader, to io.Writer) (target, ready string) {
	const (
		greeting = 3  // the version, and one method
		request  = 10 // the version, the command, a reserved byte, the kind of address, the address, the port
		v4       = 1
	)

	if _, err := io.ReadFull(from, make([]byte, greeting)); err != nil {
		return "", ""
	}

	if _, err := io.WriteString(to, "\x05\x00"); err != nil {
		return "", ""
	}

	sent := make([]byte, request)
	if _, err := io.ReadFull(from, sent); err != nil || sent[3] != v4 {
		return "", ""
	}

	port := strconv.Itoa(int(binary.BigEndian.Uint16(sent[8:])))

	return net.JoinHostPort(net.IP(sent[4:8]).String(), port), "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
}

// throughEach runs a test through a relay of each scheme, with a Config
// that takes it and trusts the server given and the relay.
func throughEach(
	t *testing.T, server *httptest.Server, run func(t *testing.T, proxy *relay, config xhttp.Config),
) {
	t.Helper()

	for _, scheme := range []string{"socks5", "http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()

			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())

			var certificate *tls.Certificate

			if scheme == "https" {
				own := local(t)
				roots.AddCert(own.Leaf)

				certificate = &own
			}

			proxy := relaying(t, scheme, certificate)

			run(t, proxy, xhttp.Config{Roots: roots, Proxy: http.ProxyURL(proxy.address)})
		})
	}
}

// behind is an https server that speaks HTTP/2 or does not.
func behind(t *testing.T, major int, handler http.HandlerFunc) *httptest.Server {
	t.Helper()

	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = major == 2

	startTLS(t, server)
	t.Cleanup(server.Close)

	return server
}

// awaitEach receives count values, or fails the test at the end of ctx.
func awaitEach(ctx context.Context, t *testing.T, values <-chan struct{}, count int, what string) {
	t.Helper()

	for got := range count {
		select {
		case <-values:
		case <-ctx.Done():
			t.Fatalf("%d connections %s, want %d", got, what, count)
		}
	}
}

// TestASilentProxyFailsTheRequest: a proxy that takes the connection and
// answers nothing fails a request that has no deadline near with
// ErrStalled, which names the proxy, and its connection is closed.
func TestASilentProxyFailsTheRequest(t *testing.T) {
	t.Parallel()

	throughEach(t, behind(t, 1, ok), func(t *testing.T, proxy *relay, config xhttp.Config) {
		t.Helper()

		ctx, cancel := context.WithTimeout(t.Context(), guard)
		defer cancel()

		config.StallTimeout = patient

		_, err := get(ctx, t, xhttp.NewClient(config), "https://192.0.2.1/")
		if !errors.Is(err, xhttp.ErrStalled) || !strings.Contains(err.Error(), proxy.address.String()) {
			t.Errorf("%v, want ErrStalled and the proxy's name", err)
		}

		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Errorf("%v is the error of a context, and the caller's has not ended", err)
		}

		if timeout, found := errors.AsType[net.Error](errors.Unwrap(err)); !found || !timeout.Timeout() {
			t.Errorf("%v, want a timeout in its chain", err)
		}

		awaitEach(ctx, t, proxy.left, 1, "were closed")
	})
}

// TestAProxyThatAnswersAgainIsReached: as many requests as a host may have
// connections are given up while their proxy is silent, and the next is
// served once the proxy answers.
func TestAProxyThatAnswersAgainIsReached(t *testing.T) {
	t.Parallel()

	const most = 100

	server := behind(t, 1, ok)

	throughEach(t, server, func(t *testing.T, proxy *relay, config xhttp.Config) {
		t.Helper()

		ctx, cancel := context.WithTimeout(t.Context(), guard)
		defer cancel()

		client := xhttp.NewClient(config)
		given, giveUp := context.WithCancel(ctx)

		defer giveUp()

		var requests sync.WaitGroup

		for range most {
			requests.Go(func() {
				if _, err := get(given, t, client, server.URL); !errors.Is(err, context.Canceled) {
					t.Errorf("a request that was given up: %v, want its context's error", err)
				}
			})
		}

		awaitEach(ctx, t, proxy.reached, most, "reached the proxy")
		giveUp()
		requests.Wait()

		proxy.answers.Store(true)

		if status, err := get(ctx, t, client, server.URL); err != nil || status != http.StatusOK {
			t.Errorf("the request after them: %d, %v; want 200", status, err)
		}
	})
}

// TestAConnectionThroughAProxyOutlivesTheTimeToOpenIt: what a proxy is
// given to open a connection is no limit to what travels on it: a response
// that takes longer is read whole, and the next request goes on the same
// connection.
func TestAConnectionThroughAProxyOutlivesTheTimeToOpenIt(t *testing.T) {
	t.Parallel()

	for name, major := range map[string]int{"HTTP/1": 1, "HTTP/2": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := behind(t, major, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "first")
				_ = http.NewResponseController(w).Flush()

				if r.URL.Path == "/long" {
					time.Sleep(passing)
				}

				_, _ = io.WriteString(w, "second")
			})

			throughEach(t, server, func(t *testing.T, proxy *relay, config xhttp.Config) {
				t.Helper()

				proxy.answers.Store(true)

				client := xhttp.NewClient(config)

				for _, path := range []string{"/long", "/"} {
					resp := open(t, client, server.URL+path, major)

					content, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()

					if err != nil || string(content) != "firstsecond" {
						t.Errorf("%s: read %q, %v; want the whole body", path, content, err)
					}
				}

				if opened := proxy.opened.Load(); opened != 1 {
					t.Errorf("the proxy opened %d connections, want the one", opened)
				}
			})
		})
	}
}

// TestAConnectionOpenedForARequestGivenUpIsTheNextRequests: a connection the
// proxy opened for a request that was given up, and that the next request
// takes before its time has passed, is that request's as any other is: a
// response that takes longer than a proxy is given is read whole.
func TestAConnectionOpenedForARequestGivenUpIsTheNextRequests(t *testing.T) {
	t.Parallel()

	for name, major := range map[string]int{"HTTP/1": 1, "HTTP/2": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := behind(t, major, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "first")
				_ = http.NewResponseController(w).Flush()

				time.Sleep(passing)

				_, _ = io.WriteString(w, "second")
			})

			throughEach(t, server, func(t *testing.T, proxy *relay, config xhttp.Config) {
				t.Helper()

				ctx, cancel := context.WithTimeout(t.Context(), guard)
				defer cancel()

				proxy.late = make(chan struct{})
				proxy.answers.Store(true)

				client := xhttp.NewClient(config)
				given, giveUp := context.WithCancel(ctx)

				defer giveUp()

				var request sync.WaitGroup

				request.Go(func() {
					if _, err := get(given, t, client, server.URL); !errors.Is(err, context.Canceled) {
						t.Errorf("the request that was given up: %v, want its context's error", err)
					}
				})

				awaitEach(ctx, t, proxy.reached, 1, "reached the proxy")
				giveUp()
				request.Wait()
				close(proxy.late)

				// The time net/http takes to finish the connection nobody
				// waits for, and to keep it: well within what a proxy is given.
				time.Sleep(2 * time.Second)

				resp := open(t, client, server.URL, major)

				content, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()

				if err != nil || string(content) != "firstsecond" {
					t.Errorf("read %q, %v; want the whole body", content, err)
				}

				if opened := proxy.opened.Load(); opened != 1 {
					t.Errorf("the proxy opened %d connections, want the one the request given up left", opened)
				}
			})
		})
	}
}

// TestAConnectionThroughAProxyNoRequestTookIsClosed: a connection the proxy
// opened for a request that was given up is closed when its time has
// passed, and costs the next request a connection of its own and nothing
// else, one that could not be sent twice included.
func TestAConnectionThroughAProxyNoRequestTookIsClosed(t *testing.T) {
	t.Parallel()

	for name, major := range map[string]int{"HTTP/1": 1, "HTTP/2": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := behind(t, major, ok)

			throughEach(t, server, func(t *testing.T, proxy *relay, config xhttp.Config) {
				t.Helper()

				ctx, cancel := context.WithTimeout(t.Context(), guard)
				defer cancel()

				proxy.late = make(chan struct{})
				proxy.answers.Store(true)

				client := xhttp.NewClient(config)
				given, giveUp := context.WithCancel(ctx)

				defer giveUp()

				var request sync.WaitGroup

				request.Go(func() {
					if _, err := get(given, t, client, server.URL); !errors.Is(err, context.Canceled) {
						t.Errorf("the request that was given up: %v, want its context's error", err)
					}
				})

				awaitEach(ctx, t, proxy.reached, 1, "reached the proxy")
				giveUp()
				request.Wait()
				close(proxy.late)
				awaitEach(ctx, t, proxy.left, 1, "were closed")

				req, err := http.NewRequestWithContext(
					ctx, http.MethodPost, server.URL, io.MultiReader(strings.NewReader("once")),
				)
				if err != nil {
					t.Fatal(err)
				}

				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("the next request: %v", err)
				}

				_ = resp.Body.Close()

				if opened := proxy.opened.Load(); resp.StatusCode != http.StatusOK || opened != 2 {
					t.Errorf(
						"the next request: %d, over connection %d; want 200, over the second",
						resp.StatusCode,
						opened,
					)
				}
			})
		})
	}
}
