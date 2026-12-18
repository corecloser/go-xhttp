package xhttp_test

// The proxy: which one a request takes, what it is sent, and what is kept
// from it. The stand-in here opens no tunnel: it keeps what it was asked and
// answers 502, which is all these tests need of it.

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

var errNoProxy = errors.New("the stand-in picked no proxy")

// asked is what a proxy was sent.
type asked struct {
	method, target, agent, credentials string
}

// standIn is a proxy that tunnels nothing and keeps what it was asked.
type standIn struct {
	server *httptest.Server
	roots  *x509.CertPool

	mu   sync.Mutex
	seen []asked
}

// proxying starts a stand-in, reached in cleartext or over TLS.
func proxying(t *testing.T, secured bool) *standIn {
	t.Helper()

	proxy := &standIn{}

	proxy.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.mu.Lock()
		proxy.seen = append(proxy.seen, asked{
			method:      r.Method,
			target:      r.Host,
			agent:       r.Header.Get("User-Agent"),
			credentials: r.Header.Get("Proxy-Authorization"),
		})
		proxy.mu.Unlock()

		w.WriteHeader(http.StatusBadGateway)
	}))

	if secured {
		startTLS(t, proxy.server)

		proxy.roots = x509.NewCertPool()
		proxy.roots.AddCert(proxy.server.Certificate())
	} else {
		proxy.server.Start()
	}

	t.Cleanup(proxy.server.Close)

	return proxy
}

// address is the stand-in's URL, with credentials or without.
func (p *standIn) address(t *testing.T, credentials *url.Userinfo) *url.URL {
	t.Helper()

	address, err := url.Parse(p.server.URL)
	if err != nil {
		t.Fatal(err)
	}

	address.User = credentials

	return address
}

// took returns what the stand-in was asked since the last call.
func (p *standIn) took() []asked {
	p.mu.Lock()
	defer p.mu.Unlock()

	seen := p.seen
	p.seen = nil

	return seen
}

// byName is address with the name of this host in place of its address.
func byName(t *testing.T, address *url.URL) *url.URL {
	t.Helper()

	named := *address
	named.Host = net.JoinHostPort("localhost", address.Port())

	return &named
}

// TestAProxysCredentialsCrossNoNetworkInCleartext: a proxy whose URL holds
// credentials is reached over https, or at a loopback address, which is on
// this host. Any other is not reached, and the request fails with
// ErrCleartext before the proxy hears of it, unless the transport sends
// cleartext: one at another address, and one under a name, localhost
// included, which is whatever the resolver says. A proxy with no
// credentials is reached either way.
func TestAProxysCredentialsCrossNoNetworkInCleartext(t *testing.T) {
	t.Parallel()

	const basic = "Basic dXNlcjpzZWNyZXQ=" // user:secret

	credentials := url.UserPassword("user", "secret")
	plain, secured := proxying(t, false), proxying(t, true)

	connect := func(sent string) []asked {
		return []asked{{http.MethodConnect, "server.test:443", "contract/1", sent}}
	}

	// A port nothing listens at: a proxy there is refused, or it is dialed.
	// Port 0 is no port a server has, and a connection to it fails at once
	// on every system. The port of a listener that was closed is free: it
	// may be another test's server by the time it is asked.
	const port = "0"

	// at is a proxy with credentials at host, where nothing listens.
	at := func(scheme, host string) *url.URL {
		return &url.URL{Scheme: scheme, User: credentials, Host: net.JoinHostPort(host, port)}
	}

	for name, through := range map[string]struct {
		proxy     *standIn
		address   *url.URL
		cleartext bool
		refused   bool
		seen      []asked
	}{
		"an http proxy on this host, with credentials": {
			plain, plain.address(t, credentials), false, false, connect(basic),
		},
		"an http proxy on this host, with a user and no password": {
			plain, plain.address(t, url.User("user")), false, false, connect("Basic dXNlcjo="),
		},
		"an http proxy on this host, with none": {
			plain, plain.address(t, nil), false, false, connect(""),
		},
		"an http proxy under the name localhost, with credentials": {
			plain, byName(t, plain.address(t, credentials)), false, true, nil,
		},
		"an http proxy under the name localhost, with a user and no password": {
			plain, byName(t, plain.address(t, url.User("user"))), false, true, nil,
		},
		"an http proxy under the name localhost, with none": {
			plain, byName(t, plain.address(t, nil)), false, false, connect(""),
		},
		"an http proxy under the name localhost, with credentials, under Cleartext": {
			plain, byName(t, plain.address(t, credentials)), true, false, connect(basic),
		},
		"an https proxy with credentials": {
			secured, secured.address(t, credentials), false, false, connect(basic),
		},

		// Where nothing listens: refused, or dialed in vain.
		"an http proxy at another address, with credentials":                  {nil, at("http", "192.0.2.1"), false, true, nil},
		"an http proxy at the address of every interface":                     {nil, at("http", "0.0.0.0"), false, true, nil},
		"an http proxy at the IPv6 address of every interface":                {nil, at("http", "::"), false, true, nil},
		"an http proxy at an address of a link":                               {nil, at("http", "fe80::1%lo0"), false, true, nil},
		"an http proxy under another name":                                    {nil, at("http", "proxy.test"), false, true, nil},
		"an http proxy under a name that ends as this host's does":            {nil, at("http", "proxy.localhost"), false, true, nil},
		"an http proxy at this host's address in two numbers":                 {nil, at("http", "127.1"), false, true, nil},
		"an http proxy at this host's address in one number":                  {nil, at("http", "2130706433"), false, true, nil},
		"an http proxy at this host's address in hexadecimal":                 {nil, at("http", "0x7f.0.0.1"), false, true, nil},
		"an http proxy at this host's address in octal":                       {nil, at("http", "0177.0.0.1"), false, true, nil},
		"an http proxy at this host's IPv6 address":                           {nil, at("http", "::1"), false, false, nil},
		"an http proxy at this host's IPv6 address, written in full":          {nil, at("http", "0:0:0:0:0:0:0:1"), false, false, nil},
		"an http proxy at this host's address as IPv6 carries it":             {nil, at("http", "::ffff:127.0.0.1"), false, false, nil},
		"a SOCKS5 proxy on this host, with credentials":                       {nil, at("socks5", "127.0.0.1"), false, false, nil},
		"a SOCKS5 proxy under the name localhost, with credentials":           {nil, at("socks5", "localhost"), false, true, nil},
		"a SOCKS5 proxy at another address, with credentials":                 {nil, at("socks5", "192.0.2.1"), false, true, nil},
		"a SOCKS5 proxy under the name localhost, with none":                  {nil, &url.URL{Scheme: "socks5", Host: "localhost:" + port}, false, false, nil},
		"a SOCKS5 proxy under the name localhost, with some, under Cleartext": {nil, at("socks5", "localhost"), true, false, nil},
	} {
		config := xhttp.Config{
			Proxy:     http.ProxyURL(through.address),
			Cleartext: through.cleartext,
			UserAgent: "contract/1",
		}

		if through.proxy != nil {
			config.Roots = through.proxy.roots
		}

		// Never answered: the stand-in opens no tunnel, and nothing listens
		// at the other addresses.
		_, err := get(t.Context(), t, xhttp.NewClient(config), "https://server.test/")
		if err == nil || errors.Is(err, xhttp.ErrCleartext) != through.refused {
			t.Errorf("%s: %v; ErrCleartext: %t, want %t", name, err, !through.refused, through.refused)
		}

		if through.proxy == nil {
			continue
		}

		if seen := through.proxy.took(); len(seen) != len(through.seen) ||
			len(seen) == 1 && seen[0] != through.seen[0] {
			t.Errorf("%s: the proxy was asked %+v, want %+v", name, seen, through.seen)
		}
	}
}

// TestEveryLoopbackAddressIsThisHost: the whole of 127.0.0.0/8 is, by the
// address alone: a proxy there is sent its credentials, or dialed in vain
// where the host has no such address.
func TestEveryLoopbackAddressIsThisHost(t *testing.T) {
	t.Parallel()

	for _, host := range []string{"127.0.0.2", "127.255.255.254"} {
		proxy := &url.URL{Scheme: "http", User: url.UserPassword("user", "secret"), Host: host + ":9"}

		// Not every host answers at once for an address it does not have.
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)

		_, err := get(ctx, t, xhttp.NewClient(xhttp.Config{Proxy: http.ProxyURL(proxy)}), "https://server.test/")

		cancel()

		if err == nil || errors.Is(err, xhttp.ErrCleartext) {
			t.Errorf("a proxy with credentials at %s: %v, want an error of the dialing", host, err)
		}
	}
}

// TestWhatPicksAProxyIsTheCallers: an error of Config.Proxy is the request's,
// unchanged, and a Proxy that picks none sends the request straight.
func TestWhatPicksAProxyIsTheCallers(t *testing.T) {
	t.Parallel()

	server, roots := secure(t, ok, nil)

	failing := xhttp.Config{
		Roots: roots,
		Proxy: func(*http.Request) (*url.URL, error) { return nil, errNoProxy },
	}

	if _, err := get(t.Context(), t, xhttp.NewClient(failing), server.URL); !errors.Is(err, errNoProxy) ||
		errors.Is(err, xhttp.ErrCleartext) {
		t.Errorf("a Proxy that fails: %v, want its own error", err)
	}

	direct := xhttp.Config{
		Roots: roots,
		Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }, //nolint:nilnil // no proxy and no error, as net/http reads it
	}

	if status, err := get(t.Context(), t, xhttp.NewClient(direct), server.URL); err != nil || status != http.StatusOK {
		t.Errorf("a Proxy that picks none: %d, %v; want 200", status, err)
	}
}

// TestTheTunnelRequestIsAsNetHTTPSendsIt: with no UserAgent named, the
// CONNECT a proxy is sent is the one net/http's own transport sends.
func TestTheTunnelRequestIsAsNetHTTPSendsIt(t *testing.T) {
	t.Parallel()

	proxy := proxying(t, false)

	for _, transport := range []http.RoundTripper{
		&http.Transport{Proxy: http.ProxyURL(proxy.address(t, nil))},
		xhttp.NewTransport(xhttp.Config{Proxy: http.ProxyURL(proxy.address(t, nil))}),
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://server.test/", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}

		resp, err := transport.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()

			t.Fatal("a proxy that opens no tunnel carried a request")
		}
	}

	if seen := proxy.took(); len(seen) != 2 || seen[0] != seen[1] {
		t.Errorf("the proxy was asked, through net/http and through xhttp: %+v", seen)
	}
}

// TestTheProxyIsTheEnvironments: a transport whose Config names no proxy
// takes the one the environment names. net/http reads the environment once
// for a process, so the request is made by this test binary run again, with
// an environment of its own.
func TestTheProxyIsTheEnvironments(t *testing.T) {
	t.Parallel()

	const target = "XHTTP_TEST_TARGET"

	if address := os.Getenv(target); address != "" {
		// The second run: the request is all it is for, and what it ends
		// in is the first run's to judge by what the proxy was asked.
		_, _ = get(t.Context(), t, xhttp.NewClient(xhttp.Config{UserAgent: "contract/1"}), address)

		return
	}

	proxy := proxying(t, false)

	again := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTheProxyIsTheEnvironments$")

	// With credentials, as an environment that proxies what runs in it on
	// its own host has them: at a loopback address, in cleartext.
	named := proxy.address(t, url.UserPassword("user", "secret")).String()

	again.Env = append(os.Environ(),
		"HTTPS_PROXY="+named, "https_proxy="+named,
		"NO_PROXY=", "no_proxy=",
		target+"=https://server.test/",
	)

	if output, err := again.CombinedOutput(); err != nil {
		t.Fatalf("the second run: %v\n%s", err, output)
	}

	want := asked{http.MethodConnect, "server.test:443", "contract/1", "Basic dXNlcjpzZWNyZXQ="}

	if seen := proxy.took(); len(seen) != 1 || seen[0] != want {
		t.Errorf("the proxy the environment names was asked %+v, want %+v", seen, want)
	}
}
