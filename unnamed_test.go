package xhttp_test

// The contract of Config.Unnamed, from xhttp's docs, from crypto/tls's for
// what a client can hold a server to (https://pkg.go.dev/crypto/tls#Config)
// and from crypto/x509's for a chain
// (https://pkg.go.dev/crypto/x509#Certificate.Verify):
//   - a transport, and a dialer, complete a handshake with a server whose
//     certificate chains to Roots through the certificates the server
//     presents with it, is within its dates and is one for authenticating a
//     server: whatever names it bears, none included, and whatever host it
//     is asked by; over HTTP/1 and HTTP/2;
//   - the server is told no name, which one under roots is;
//   - any other server fails the handshake with crypto/tls's error for a
//     certificate it does not verify, x509's in its chain, and with none of
//     the package's own: a server of other roots, one out of its dates, one
//     whose certificate is for authenticating a client, of the same roots,
//     and one that does not present what is between it and the roots.
//     Nothing of the request is sent;
//   - a server the roots vouch for whose keys the level does not take is
//     ErrWeakKey, and the TLS level is the transport's as under any Config;
//   - it goes with an Identity;
//   - such a transport takes no proxy, the environment's included;
//     NewTransport panics on Unnamed without Roots, and with a Pin, an
//     Authority, a Proxy or Cleartext, and NewDialer on Unnamed without
//     Roots.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

// told is a handler that answers with the name the client asked the server
// for in its hello.
func told(w http.ResponseWriter, r *http.Request) {
	_, _ = io.WriteString(w, "told "+strconv.Quote(r.TLS.ServerName))
}

// at is address, a server's at 127.0.0.1, by another host for that
// address: the name localhost.
func at(t *testing.T, address, host string) string {
	t.Helper()

	if !strings.Contains(address, "127.0.0.1") {
		t.Fatalf("the server is at %s, want an address at 127.0.0.1", address)
	}

	return strings.Replace(address, "127.0.0.1", host, 1)
}

// unnamed is the certificates of servers an authority vouches for and a
// host name tells nothing of, by what each is.
func unnamed(t *testing.T, authority tls.Certificate) map[string]tls.Certificate {
	t.Helper()

	return map[string]tls.Certificate{
		"that bears no name": issued(t, authority, func(template *x509.Certificate) { template.URIs = nil }),
		"that bears another host's name": issued(t, authority, func(template *x509.Certificate) {
			template.URIs, template.DNSNames = nil, []string{"another.test"}
		}),
		"that bears a URI":                       issued(t, authority, nil),
		"under an intermediate that it presents": issued(t, intermediate(t, authority), nil),
	}
}

// TestAnUnnamedServerIsReachedUnderItsRoots: a transport reaches a server
// the roots vouch for whatever its certificate names and whatever host it
// is asked by, over both versions of HTTP, and tells it no name; one under
// roots tells the same server the name it asks for.
func TestAnUnnamedServerIsReachedUnderItsRoots(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)

	for name, certificate := range unnamed(t, authority) {
		eachVersion(t, func(t *testing.T, major int) {
			t.Helper()

			server := serve(t, certificate, major, nil, told)
			through := xhttp.NewClient(xhttp.Config{Roots: roots, Unnamed: true})

			for _, host := range []string{"127.0.0.1", "localhost"} {
				got, err := ask(t, through, at(t, server.address, host))
				if err != nil || got.body != `told ""` || got.major != major {
					t.Errorf(
						"a server %s, asked by %s: %q over HTTP/%d, %v; want it told no name, over HTTP/%d",
						name, host, got.body, got.major, err, major,
					)
				}
			}
		})
	}

	t.Run("and one under roots is told its name", func(t *testing.T) {
		t.Parallel()

		certificate, roots := rooted(t, func(template *x509.Certificate) { template.DNSNames = []string{"localhost"} })
		server := serve(t, certificate, 1, nil, told)

		got, err := ask(t, xhttp.NewClient(xhttp.Config{Roots: roots}), at(t, server.address, "localhost"))
		if err != nil || got.body != `told "localhost"` {
			t.Errorf("a server under roots, asked by its name: %q, %v; want it told localhost", got.body, err)
		}
	})
}

// TestADialerReachesAnUnnamedServer: so does a dialer, by an address and by
// a name, and the connection is the caller's as any it makes.
func TestADialerReachesAnUnnamedServer(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)

	for name, certificate := range unnamed(t, authority) {
		for _, host := range []string{"127.0.0.1", "localhost"} {
			t.Run(name+", by "+host, func(t *testing.T) {
				t.Parallel()

				server := speak(t, presents(certificate))

				got, err := greeted(t, xhttp.Config{Roots: roots, Unnamed: true}, at(t, server.address, host))
				if err != nil || got != "none" {
					t.Fatalf("the server greeted %q, %v; want none", got, err)
				}

				if asked := server.name.Load(); asked == nil || *asked != "" {
					t.Errorf("the server was asked for the name %v, want none", asked)
				}
			})
		}
	}
}

// TestAnUnnamedServerIsHeldToItsRoots: what the roots do not vouch for at
// this moment, as a server, fails the handshake of a transport and of a
// dialer with crypto/tls's error and x509's reason, and hears no request.
func TestAnUnnamedServerIsHeldToItsRoots(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)
	stranger, _ := vouching(t)
	paired, _ := client(t, authority, tomorrow())

	alone := issued(t, intermediate(t, authority), nil)
	alone.Certificate = alone.Certificate[:1]

	unknown := func(err error) bool {
		_, is := errors.AsType[x509.UnknownAuthorityError](err)

		return is
	}

	invalid := func(reason x509.InvalidReason) func(error) bool {
		return func(err error) bool {
			refused, is := errors.AsType[x509.CertificateInvalidError](err)

			return is && refused.Reason == reason
		}
	}

	for name, row := range map[string]struct {
		server tls.Certificate
		is     func(error) bool
	}{
		"of other roots": {server: issued(t, stranger, nil), is: unknown},
		"past its dates": {
			server: issued(t, authority, func(template *x509.Certificate) {
				template.NotAfter = time.Now().Add(-time.Hour)
			}),
			is: invalid(x509.Expired),
		},
		"before its dates": {
			server: issued(t, authority, func(template *x509.Certificate) {
				template.NotBefore = time.Now().Add(time.Hour)
			}),
			is: invalid(x509.Expired),
		},
		"for authenticating a client":                    {server: *paired, is: invalid(x509.IncompatibleUsage)},
		"under an intermediate that it does not present": {server: alone, is: unknown},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			config := xhttp.Config{Roots: roots, Unnamed: true}
			refused := func(err error) bool { return notTrusted(err) && row.is(err) && !sentinel(err) }

			server := serve(t, row.server, 1, nil, nil)

			if got, err := ask(t, xhttp.NewClient(config), server.address); !refused(err) {
				t.Errorf("a request got %+v, %v; want crypto/tls's refusal of a certificate %s", got, err, name)
			}

			if heard := server.requests.Load(); heard != 0 {
				t.Errorf("the server heard %d requests, want none", heard)
			}

			if got, err := greeted(t, config, speak(t, presents(row.server)).address); !refused(err) {
				t.Errorf("a dialer was greeted %q, %v; want crypto/tls's refusal of a certificate %s", got, err, name)
			}
		})
	}
}

// TestAnUnnamedServerIsHeldToTheLevels: the keys of the chain that vouches
// for it are held to the key level, and its TLS to the TLS level.
func TestAnUnnamedServerIsHeldToTheLevels(t *testing.T) {
	t.Parallel()

	t.Run("of keys", func(t *testing.T) {
		t.Parallel()

		light, roots := chained(t, func(template *x509.Certificate) { template.IPAddresses = nil },
			link{key: "P-256"}, link{key: "P-256"})

		if status, err := taking(t, light, xhttp.Config{Roots: roots, Unnamed: true}); !weak(err) {
			t.Errorf("a chain of P-256 at the zero level: %d, %v; want ErrWeakKey", status, err)
		}

		config := xhttp.Config{Roots: roots, Unnamed: true, MinKeys: xhttp.AnyKeys}
		if status, err := taking(t, light, config); err != nil || status != http.StatusOK {
			t.Errorf("a chain of P-256 at AnyKeys: %d, %v; want it reached", status, err)
		}

		if got, err := greeted(
			t,
			xhttp.Config{Roots: roots, Unnamed: true},
			speak(t, presents(light)).address,
		); !weak(
			err,
		) {
			t.Errorf("a dialer at the zero level was greeted %q, %v; want ErrWeakKey", got, err)
		}
	})

	t.Run("of TLS", func(t *testing.T) {
		t.Parallel()

		authority, roots := vouching(t)

		server := serve(t, issued(t, authority, nil), 1, func(config *tls.Config) {
			config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		}, nil)

		_, err := ask(t, xhttp.NewClient(xhttp.Config{Roots: roots, Unnamed: true}), server.address)
		if !errors.Is(err, xhttp.ErrHandshakeRefused) || notTrusted(err) {
			t.Errorf("a server with TLS 1.2 alone, at the zero level: %v; want ErrHandshakeRefused", err)
		}

		config := xhttp.Config{Roots: roots, Unnamed: true, MinTLS: xhttp.AnyClassical}
		if got, err := ask(t, xhttp.NewClient(config), server.address); err != nil || got.status != http.StatusOK {
			t.Errorf("a server with TLS 1.2 alone, at AnyClassical: %+v, %v; want it reached", got, err)
		}
	})
}

// TestAnUnnamedServerIsPresentedTheIdentity: the server sees the
// certificate of a transport's and of a dialer's Identity.
func TestAnUnnamedServerIsPresentedTheIdentity(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)
	clientsAuthority, clients := vouching(t)
	identity, serial := client(t, clientsAuthority, tomorrow())
	certificate := issued(t, authority, func(template *x509.Certificate) { template.URIs = nil })
	config := xhttp.Config{Roots: roots, Unnamed: true, Identity: always(identity)}

	demands := func(config *tls.Config) {
		config.ClientAuth, config.ClientCAs = tls.RequireAndVerifyClientCert, clients
	}

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		got, err := ask(t, xhttp.NewClient(config), serve(t, certificate, major, demands, nil).address)
		if err != nil || got.body != serial || got.major != major {
			t.Errorf(
				"the server saw %q over HTTP/%d, %v; want %s over HTTP/%d",
				got.body,
				got.major,
				err,
				serial,
				major,
			)
		}
	})

	t.Run("a dialer", func(t *testing.T) {
		t.Parallel()

		asking := presents(certificate)
		demands(asking)

		if got, err := greeted(t, config, speak(t, asking).address); err != nil || got != serial {
			t.Errorf("the server greeted %q, %v; want %s", got, err, serial)
		}
	})
}

// TestUnnamedIsForRootsOfTheProgramsOwn: a Config that is Unnamed panics
// without Roots, which would be the system's, and with what Roots exclude
// or what would reach another server than one of theirs.
func TestUnnamedIsForRootsOfTheProgramsOwn(t *testing.T) {
	t.Parallel()

	panics := func(run func()) (panicked bool) {
		defer func() { panicked = recover() != nil }()

		run()

		return false
	}

	roots := x509.NewCertPool()
	pin := pinned(t, "device.test", strings.Repeat("ab", 32))
	authority := under(roots, anyone)
	identity := always(&tls.Certificate{})

	for name, config := range map[string]xhttp.Config{
		"without Roots":                      {Unnamed: true},
		"with a Pin":                         {Unnamed: true, Pin: pin},
		"with a Pin and Roots":               {Unnamed: true, Pin: pin, Roots: roots},
		"with an Authority":                  {Unnamed: true, Authority: authority},
		"with an Authority and Roots":        {Unnamed: true, Authority: authority, Roots: roots},
		"with an Identity and no Roots":      {Unnamed: true, Identity: identity},
		"at Obsolete":                        {Unnamed: true, Roots: roots, MinTLS: xhttp.Obsolete},
		"at a key level there is none of":    {Unnamed: true, Roots: roots, MinKeys: xhttp.AnyKeys + 1},
		"at a level of TLS there is none of": {Unnamed: true, Roots: roots, MinTLS: xhttp.Obsolete + 1},
	} {
		if !panics(func() { xhttp.NewTransport(config) }) {
			t.Errorf("Unnamed %s: NewTransport did not panic", name)
		}

		if !panics(func() { xhttp.NewDialer(config) }) {
			t.Errorf("Unnamed %s: NewDialer did not panic", name)
		}
	}

	for name, config := range map[string]xhttp.Config{
		"with a Proxy":   {Unnamed: true, Roots: roots, Proxy: http.ProxyFromEnvironment},
		"with Cleartext": {Unnamed: true, Roots: roots, Cleartext: true},
	} {
		if !panics(func() { xhttp.NewTransport(config) }) {
			t.Errorf("Unnamed %s: NewTransport did not panic", name)
		}
	}

	for name, config := range map[string]xhttp.Config{
		"with Roots":       {Unnamed: true, Roots: roots},
		"with an Identity": {Unnamed: true, Roots: roots, Identity: identity},
		"at the lowest levels, offline": {
			Unnamed: true, Roots: roots, MinTLS: xhttp.AnyClassical, MinKeys: xhttp.AnyKeys, Offline: true,
		},
	} {
		if panics(func() { xhttp.NewTransport(config) }) {
			t.Errorf("Unnamed %s: NewTransport panicked", name)
		}

		if panics(func() { xhttp.NewDialer(config) }) {
			t.Errorf("Unnamed %s: NewDialer panicked", name)
		}
	}

	with := xhttp.Config{Unnamed: true, Roots: roots, UserAgent: "contract/1", StallTimeout: -1}

	if panics(func() { xhttp.NewTransport(with) }) {
		t.Error("Unnamed with a UserAgent and a StallTimeout: NewTransport panicked")
	}
}

// TestAnUnnamedTransportTakesNoProxy: the environment's proxy is not asked.
// As for a pinned transport, the request is made by this test binary run
// again, with an environment of its own, for an address where nothing
// answers.
func TestAnUnnamedTransportTakesNoProxy(t *testing.T) {
	t.Parallel()

	const target = "XHTTP_TEST_UNNAMED"

	if server := os.Getenv(target); server != "" {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		through := xhttp.NewClient(xhttp.Config{Roots: x509.NewCertPool(), Unnamed: true})

		if _, err := get(ctx, t, through, (&url.URL{Scheme: "https", Host: server}).String()); err == nil {
			t.Error("a request for an address where nothing answers was answered")
		}

		return
	}

	proxy := proxying(t, false)

	again := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAnUnnamedTransportTakesNoProxy$")

	again.Env = append(os.Environ(),
		"HTTPS_PROXY="+proxy.server.URL, "https_proxy="+proxy.server.URL,
		"NO_PROXY=", "no_proxy=",
		target+"=192.0.2.1",
	)

	if output, err := again.CombinedOutput(); err != nil {
		t.Fatalf("the second run: %v\n%s", err, output)
	}

	if seen := proxy.took(); len(seen) != 0 {
		t.Errorf("the proxy the environment names was asked %+v by an Unnamed transport", seen)
	}
}

// TestAnUnnamedAddressIsStillOneWithAHost: a dialer dials nothing for an
// address that has no host, as under any Config.
func TestAnUnnamedAddressIsStillOneWithAHost(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)
	server := speak(t, presents(issued(t, authority, nil)))

	_, port, err := net.SplitHostPort(server.address)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := xhttp.NewDialer(xhttp.Config{Roots: roots, Unnamed: true}).DialContext(t.Context(), "tcp", ":"+port)

	if _, refused := errors.AsType[*net.AddrError](err); conn != nil || !refused {
		t.Errorf("a connection %v and the error %v; want no connection, and an address refused", conn, err)
	}

	if made := server.connections.Load(); made != 0 {
		t.Errorf("the server was connected to %d times, want never", made)
	}
}
