package xhttp_test

// The contract of a Dialer, from its documentation:
//   - it returns a connection once the TLS handshake is done, with the
//     server its Config knows: by the roots and the host of the address, by
//     a Pin, by an Authority, and it presents its Identity;
//   - the connection is no HTTP's: what is written is what the server reads,
//     and no protocol is offered it; it is an *xhttp.Conn, around the
//     *tls.Conn;
//   - any other server fails as it fails a transport, and no connection is
//     returned;
//   - nothing is dialed when it is offline, for an address that is not the
//     pinned server's or that has no host, or over a network that is not TCP;
//     over "tcp4" and "tcp6" it dials an address of that family, and no
//     other;
//   - its context bounds the connecting and the handshake, and nothing of
//     the connection once it is returned;
//   - a handshake that fails with no name of its own is ErrHandshakeRefused,
//     but one the network ended, which is ErrHandshakeInterrupted, and one
//     the context ended;
//   - a server that refuses the client's certificate is ErrIdentityRefused:
//     of DialContext with TLS 1.2, of a read with TLS 1.3, which the
//     *tls.Conn inside leaves as crypto/tls words it;
//   - a connection made with an Identity ends with its certificate, and
//     one made under an Authority with the server's, in ErrExpired;
//   - net/smtp, which tells TLS by the type *tls.Conn, authenticates over
//     the Conn field of the connection, and not over the connection;
//   - a Dialer is safe for concurrent use;
//   - NewDialer panics on what a Config says of requests, and on what a
//     Config cannot say together.

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/smtp"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

// spoken is a TLS server that is no HTTP server.
type spoken struct {
	address string

	// connections is how many it accepted; name and protocols are what the
	// last client asked for by name and offered to speak.
	connections atomic.Int32
	name        atomic.Pointer[string]
	protocols   atomic.Pointer[[]string]
}

// speak starts a TLS server under config that greets each client with a
// line, the serial number of the certificate it presented or "none", and
// then sends back what it is sent.
func speak(t *testing.T, config *tls.Config) *spoken {
	t.Helper()

	made := &spoken{}

	config = config.Clone()
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		made.name.Store(&hello.ServerName)
		made.protocols.Store(&hello.SupportedProtos)

		return nil, nil //nolint:nilnil // crypto/tls's way to say: the Config it has
	}

	made.address = answeringEachConnection(t, func(conn net.Conn) {
		made.connections.Add(1)

		secured := tls.Server(conn, config)

		if err := secured.HandshakeContext(t.Context()); err != nil {
			// As a careful server ends: an alert is lost with a connection
			// that is reset, as one closed with something unread is.
			if tcp, ok := conn.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}

			_, _ = io.Copy(io.Discard, conn)

			return
		}

		who := "none"
		if presented := secured.ConnectionState().PeerCertificates; len(presented) != 0 {
			who = presented[0].SerialNumber.String()
		}

		_, _ = io.WriteString(secured, who+"\n")
		_, _ = io.Copy(secured, secured)
	})

	return made
}

// greeted dials address under config and returns the line the server greets
// with, once a line of no HTTP has come back as it was sent.
func greeted(t *testing.T, config xhttp.Config, address string) (string, error) {
	t.Helper()

	conn, err := xhttp.NewDialer(config).DialContext(t.Context(), "tcp", address)
	if err != nil {
		if conn != nil {
			t.Errorf("a connection came back with the error %v", err)
		}

		return "", err
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	lines := bufio.NewReader(conn)

	greeting, err := lines.ReadString('\n')
	if err != nil {
		return "", err
	}

	const sent = "PING not HTTP at all\n"

	if _, err = io.WriteString(conn, sent); err != nil {
		t.Errorf("writing to the connection: %v", err)
	}

	if back, err := lines.ReadString('\n'); err != nil || back != sent {
		t.Errorf("the server sent back %q, %v; want what it was sent", back, err)
	}

	made, is := conn.(*xhttp.Conn)
	if !is || made.Conn == nil || !made.ConnectionState().HandshakeComplete {
		t.Errorf("the connection is a %T; want an *xhttp.Conn around a *tls.Conn whose handshake is done", conn)
	}

	return strings.TrimSuffix(greeting, "\n"), nil
}

// rooted is a server's certificate at this host's addresses, with keys the
// zero Config takes, and the pool of its root.
func rooted(t *testing.T, change func(*x509.Certificate)) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	return chained(t, change, link{key: "P-521"}, link{key: "P-521"})
}

// presents is the TLS of a server that has that certificate.
func presents(certificate tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}
}

// sentinel reports whether err is one of the package's own.
func sentinel(err error) bool {
	for _, one := range []error{
		xhttp.ErrOffline, xhttp.ErrHandshakeRefused, xhttp.ErrHandshakeInterrupted, xhttp.ErrPinMismatch,
		xhttp.ErrAuthorityMismatch, xhttp.ErrWeakKey, xhttp.ErrIdentity, xhttp.ErrIdentityRefused, xhttp.ErrExpired,
	} {
		if errors.Is(err, one) {
			return true
		}
	}

	return false
}

// TestADialerReachesTheServerItsConfigKnows: under roots, a pin and an
// authority, with an identity and without, the connection carries what is
// written to it, and the server was asked by the host of the address and
// offered no protocol.
func TestADialerReachesTheServerItsConfigKnows(t *testing.T) {
	t.Parallel()

	byRoots, roots := rooted(t, func(template *x509.Certificate) { template.DNSNames = []string{"localhost"} })
	ofItsOwn, fingerprint := device(t, nil)
	authority, vouches := vouching(t)
	clientsAuthority, clients := vouching(t)
	identity, serial := client(t, clientsAuthority, tomorrow())
	misread, _ := client(t, clientsAuthority, tomorrow())

	asking := presents(byRoots)
	asking.ClientAuth, asking.ClientCAs = tls.RequireAndVerifyClientCert, clients

	for name, row := range map[string]struct {
		server *tls.Config
		config func(address string) xhttp.Config
		host   string
		want   string
	}{
		"under roots, by its address": {
			server: presents(byRoots),
			config: func(string) xhttp.Config { return xhttp.Config{Roots: roots} },
			host:   "127.0.0.1", want: "none",
		},
		"under roots, by its name": {
			server: presents(byRoots),
			config: func(string) xhttp.Config { return xhttp.Config{Roots: roots} },
			host:   "localhost", want: "none",
		},
		"under a pin": {
			server: presents(ofItsOwn),
			config: func(address string) xhttp.Config {
				return xhttp.Config{Pin: pinned(t, address, fingerprint)}
			},
			host: "localhost", want: "none",
		},
		"under an authority": {
			server: presents(issued(t, authority, nil)),
			config: func(string) xhttp.Config { return xhttp.Config{Authority: under(vouches, anyone)} },
			host:   "127.0.0.1", want: "none",
		},
		"with an identity": {
			server: asking,
			config: func(string) xhttp.Config { return xhttp.Config{Roots: roots, Identity: always(identity)} },
			host:   "127.0.0.1", want: serial,
		},
		// The key is held to the certificate presented, whatever was read as
		// its Leaf.
		"with an identity, and another certificate read for it": {
			server: asking,
			config: func(string) xhttp.Config {
				return xhttp.Config{Roots: roots, Identity: always(&tls.Certificate{
					Certificate: identity.Certificate, PrivateKey: identity.PrivateKey, Leaf: misread.Leaf,
				})}
			},
			host: "127.0.0.1", want: serial,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := speak(t, row.server)

			_, port, err := net.SplitHostPort(server.address)
			if err != nil {
				t.Fatal(err)
			}

			address := net.JoinHostPort(row.host, port)

			got, err := greeted(t, row.config(address), address)
			if err != nil || got != row.want {
				t.Fatalf("the server greeted %q, %v; want %q", got, err, row.want)
			}

			// crypto/tls sends no name that is an address.
			asked := ""
			if row.host == "localhost" {
				asked = row.host
			}

			if name := server.name.Load(); name == nil || *name != asked {
				t.Errorf("the server was asked for the name %v, want %q", name, asked)
			}

			if offered := server.protocols.Load(); offered == nil || len(*offered) != 0 {
				t.Errorf("the server was offered the protocols %v, want none", offered)
			}
		})
	}
}

// TestADialerRefusesAnyOtherServer: a server its Config does not know fails
// the handshake as it fails a transport's, and no connection comes back.
func TestADialerRefusesAnyOtherServer(t *testing.T) {
	t.Parallel()

	byRoots, roots := rooted(t, nil)
	_, otherRoots := rooted(t, nil)
	light, lightRoots := chained(t, nil, link{key: "P-256"}, link{key: "P-256"})
	_, fingerprint := device(t, nil)
	other, _ := device(t, nil)
	authority, vouches := vouching(t)
	_, otherVouches := vouching(t)

	for name, row := range map[string]struct {
		server tls.Certificate
		config func(address string) xhttp.Config
		host   string
		is     func(error) bool
	}{
		"roots that do not vouch for it": {
			server: byRoots,
			config: func(string) xhttp.Config { return xhttp.Config{Roots: otherRoots} },
			host:   "127.0.0.1",
			is:     func(err error) bool { return notTrusted(err) && !sentinel(err) },
		},
		"a name its certificate does not bear": {
			server: byRoots,
			config: func(string) xhttp.Config { return xhttp.Config{Roots: roots} },
			host:   "localhost",
			is:     func(err error) bool { return notTrusted(err) && !sentinel(err) },
		},
		"keys the level does not take": {
			server: light,
			config: func(string) xhttp.Config { return xhttp.Config{Roots: lightRoots} },
			host:   "127.0.0.1",
			is:     weak,
		},
		"another certificate than the pinned one": {
			server: other,
			config: func(address string) xhttp.Config {
				return xhttp.Config{Pin: pinned(t, address, fingerprint)}
			},
			host: "127.0.0.1",
			is: func(err error) bool {
				return errors.Is(err, xhttp.ErrPinMismatch) && !errors.Is(err, xhttp.ErrHandshakeRefused)
			},
		},
		"an authority that does not vouch for it": {
			server: issued(t, authority, nil),
			config: func(string) xhttp.Config { return xhttp.Config{Authority: under(otherVouches, anyone)} },
			host:   "127.0.0.1",
			is:     mismatched,
		},
		"a URI the program refuses": {
			server: issued(t, authority, nil),
			config: func(string) xhttp.Config {
				return xhttp.Config{Authority: under(vouches, func(*url.URL) error { return errNotBilling })}
			},
			host: "127.0.0.1",
			is:   func(err error) bool { return mismatched(err) && errors.Is(err, errNotBilling) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := speak(t, presents(row.server))

			_, port, err := net.SplitHostPort(server.address)
			if err != nil {
				t.Fatal(err)
			}

			address := net.JoinHostPort(row.host, port)

			if got, err := greeted(t, row.config(address), address); !row.is(err) {
				t.Errorf("the server greeted %q, %v; want the refusal of a server that is %s", got, err, name)
			}
		})
	}
}

// TestADialerDialsNothingItIsNotToReach: offline, for another address than
// the pinned server's, and over a network that is not TCP, the error is
// the one that says so and the server is not connected to.
func TestADialerDialsNothingItIsNotToReach(t *testing.T) {
	t.Parallel()

	certificate, roots := rooted(t, nil)
	_, fingerprint := device(t, nil)
	server := speak(t, presents(certificate))
	_, vouches := vouching(t)
	authority := under(vouches, func(*url.URL) error { return nil })

	// The server's port with no host, which net takes for this machine.
	port := server.address[strings.LastIndex(server.address, ":"):]

	noHost := func(err error) bool {
		refused, is := errors.AsType[*net.AddrError](err)

		return is && refused.Addr == port && !sentinel(err)
	}

	for name, row := range map[string]struct {
		config  xhttp.Config
		network string
		// address is the server's unless it is given.
		address string
		is      func(error) bool
	}{
		"offline": {
			config: xhttp.Config{Roots: roots, Offline: true}, network: "tcp",
			is: func(err error) bool { return errors.Is(err, xhttp.ErrOffline) },
		},
		"pinned to another address": {
			config: xhttp.Config{Pin: pinned(t, "127.0.0.1:1", fingerprint)}, network: "tcp",
			is: func(err error) bool { return errors.Is(err, xhttp.ErrPinMismatch) },
		},
		"pinned to another name": {
			config:  xhttp.Config{Pin: pinned(t, "device.test"+server.address[strings.LastIndex(server.address, ":"):], fingerprint)},
			network: "tcp",
			is:      func(err error) bool { return errors.Is(err, xhttp.ErrPinMismatch) },
		},
		"under roots, to no host": {
			config: xhttp.Config{Roots: roots}, network: "tcp", address: port,
			is: noHost,
		},
		"under an authority, to no host": {
			config: xhttp.Config{Authority: authority}, network: "tcp", address: port,
			is: noHost,
		},
		"pinned, to no host": {
			config: xhttp.Config{Pin: pinned(t, server.address, fingerprint)}, network: "tcp", address: port,
			is: noHost,
		},
		"over UDP": {
			config: xhttp.Config{Roots: roots}, network: "udp",
			is: func(err error) bool {
				_, unknown := errors.AsType[net.UnknownNetworkError](err)

				return unknown && !sentinel(err)
			},
		},
		"over a unix socket": {
			config: xhttp.Config{Roots: roots}, network: "unix",
			is: func(err error) bool {
				_, unknown := errors.AsType[net.UnknownNetworkError](err)

				return unknown && !sentinel(err)
			},
		},
	} {
		address := cmp.Or(row.address, server.address)

		conn, err := xhttp.NewDialer(row.config).DialContext(t.Context(), row.network, address)
		if conn != nil || !row.is(err) {
			t.Errorf(
				"%s: a connection %v and the error %v; want no connection, and the error that says so",
				name,
				conn,
				err,
			)
		}
	}

	if made := server.connections.Load(); made != 0 {
		t.Errorf("the server was connected to %d times, want never", made)
	}
}

// speakAt6 is speak at this host's IPv6 loopback address, for a server that
// says nothing and keeps the count of its clients alone; the test is
// skipped on a host that has no such address.
func speakAt6(t *testing.T, config *tls.Config) *spoken {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("this host listens at no IPv6 loopback address: %v", err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	made := &spoken{address: listener.Addr().String()}

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			made.connections.Add(1)

			go func() {
				defer func() { _ = conn.Close() }()

				_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

				secured := tls.Server(conn, config)
				if secured.HandshakeContext(t.Context()) == nil {
					_, _ = io.Copy(io.Discard, secured)
				}
			}()
		}
	}()

	return made
}

// TestADialerDialsOverTheNetworkItIsGiven: over "tcp4" a server at an IPv4
// address is reached, over "tcp6" one at an IPv6 address, and over "tcp"
// either; an address of the other family is not dialed.
func TestADialerDialsOverTheNetworkItIsGiven(t *testing.T) {
	t.Parallel()

	certificate, roots := rooted(t, nil)
	dialer := xhttp.NewDialer(xhttp.Config{Roots: roots})

	for _, row := range []struct {
		network string
		// six is set for a server at an IPv6 address.
		six, reached bool
	}{
		{"tcp4", false, true},
		{"tcp6", true, true},
		{"tcp", false, true},
		{"tcp", true, true},
		{"tcp4", true, false},
		{"tcp6", false, false},
	} {
		family := "IPv4"
		if row.six {
			family = "IPv6"
		}

		t.Run(row.network+" to an address of "+family, func(t *testing.T) {
			t.Parallel()

			start := speak
			if row.six {
				start = speakAt6
			}

			server := start(t, presents(certificate))

			conn, err := dialer.DialContext(t.Context(), row.network, server.address)
			if conn != nil {
				defer func() { _ = conn.Close() }()
			}

			made := server.connections.Load()

			if !row.reached {
				if conn != nil || err == nil || sentinel(err) || made != 0 {
					t.Errorf("a connection %v, %v, and %d to the server; want net's error and none", conn, err, made)
				}

				return
			}

			if err != nil || made != 1 {
				t.Fatalf("%v, and %d connections to the server; want one", err, made)
			}

			// The family of the address the connection was made to.
			remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
			if err != nil || remote.Addr().Is6() != row.six {
				t.Errorf("the connection is to %s, %v; want an address of %s", conn.RemoteAddr(), err, family)
			}
		})
	}
}

// TestADialersContextBoundsNothingOfTheConnection: a context that ends once
// DialContext has returned ends nothing: the connection is written to and
// read from as before.
func TestADialersContextBoundsNothingOfTheConnection(t *testing.T) {
	t.Parallel()

	certificate, roots := rooted(t, nil)
	server := speak(t, presents(certificate))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	conn, err := xhttp.NewDialer(xhttp.Config{Roots: roots}).DialContext(ctx, "tcp", server.address)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = conn.Close() }()

	cancel()

	// What watched the handshake for the context's end has had the time to
	// act on it, were it still watching.
	time.Sleep(100 * time.Millisecond)

	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	lines := bufio.NewReader(conn)

	if greeting, readErr := lines.ReadString('\n'); readErr != nil || greeting != "none\n" {
		t.Fatalf("under a context that has ended the server greeted %q, %v; want none", greeting, readErr)
	}

	const sent = "after the context\n"

	if _, err = io.WriteString(conn, sent); err != nil {
		t.Fatalf("a write under a context that has ended: %v", err)
	}

	if back, err := lines.ReadString('\n'); err != nil || back != sent {
		t.Errorf("under a context that has ended the server sent back %q, %v; want what it was sent", back, err)
	}
}

// shortly is when a certificate ends that a test of a connection waits for.
// A certificate says its end to the second, so one that ends at shortly is
// good for two seconds at least.
func shortly() time.Time { return time.Now().Add(3 * time.Second) }

// TestADialersConnectionEndsWithTheServersCertificate: under an Authority,
// a read that waits past the end of the server's certificate fails with
// ErrExpired, whatever deadline the connection was given, and so does a
// write after it.
func TestADialersConnectionEndsWithTheServersCertificate(t *testing.T) {
	t.Parallel()

	authority, vouches := vouching(t)
	brief := issued(t, authority, func(template *x509.Certificate) { template.NotAfter = shortly() })
	server := speak(t, presents(brief))

	conn, err := xhttp.NewDialer(xhttp.Config{Authority: under(vouches, anyone)}).
		DialContext(t.Context(), "tcp", server.address)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = conn.Close() }()

	// A deadline past the end is no reprieve.
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	lines := bufio.NewReader(conn)

	if greeting, readErr := lines.ReadString('\n'); readErr != nil || greeting != "none\n" {
		t.Fatalf("before its certificate ends the server greeted %q, %v; want none", greeting, readErr)
	}

	// Nothing more comes: the read waits until the certificate ends.
	if _, err = lines.ReadString('\n'); !errors.Is(err, xhttp.ErrExpired) {
		t.Errorf("a read that waited past the end of the server's certificate: %v, want ErrExpired", err)
	}

	if late := time.Since(brief.Leaf.NotAfter); late < 0 || late > 8*time.Second {
		t.Errorf("the read ended %v after the server's certificate did", late)
	}

	if _, err = io.WriteString(conn, "late\n"); !errors.Is(err, xhttp.ErrExpired) {
		t.Errorf("a write past the end of the server's certificate: %v, want ErrExpired", err)
	}
}

// mail starts a server that speaks enough SMTP over TLS for a client to
// authenticate, and counts the clients that did.
func mail(t *testing.T, config *tls.Config) (string, *atomic.Int32) {
	t.Helper()

	var authenticated atomic.Int32

	address := answeringEachConnection(t, func(conn net.Conn) {
		secured := tls.Server(conn, config)
		lines := bufio.NewReader(secured)

		_, _ = io.WriteString(secured, "220 mail.test ESMTP\r\n")

		for {
			line, err := lines.ReadString('\n')
			if err != nil {
				return
			}

			answer := "250 done\r\n"

			switch {
			case strings.HasPrefix(line, "EHLO"):
				answer = "250-mail.test\r\n250 AUTH PLAIN\r\n"
			case strings.HasPrefix(line, "AUTH"):
				authenticated.Add(1)

				answer = "235 authenticated\r\n"
			case strings.HasPrefix(line, "QUIT"):
				answer = "221 closing\r\n"
			}

			if _, err = io.WriteString(secured, answer); err != nil {
				return
			}
		}
	})

	return address, &authenticated
}

// TestNetSMTPAuthenticatesOverTheConnInside: net/smtp sends a password over
// what it knows for TLS, a *tls.Conn, or to this host. Over the connection
// a Dialer returns it sends none, and the server hears of none; over the
// Conn field of that connection it authenticates.
func TestNetSMTPAuthenticatesOverTheConnInside(t *testing.T) {
	t.Parallel()

	certificate, roots := rooted(t, nil)
	address, authenticated := mail(t, presents(certificate))

	// A name that is not this host's, to which net/smtp sends a password
	// whatever the connection: the name is what net/smtp is told, and the
	// address what is dialed.
	const name = "mail.test"

	for _, row := range []struct {
		over   string
		inside bool
	}{
		{"the connection", false},
		{"the Conn field", true},
	} {
		conn, err := xhttp.NewDialer(xhttp.Config{Roots: roots}).DialContext(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}

		made, is := conn.(*xhttp.Conn)
		if !is || made.Conn == nil {
			t.Fatalf("the connection is a %T, want an *xhttp.Conn around a *tls.Conn", conn)
		}

		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

		given := conn
		if row.inside {
			given = made.Conn
		}

		client, err := smtp.NewClient(given, name)
		if err != nil {
			t.Fatal(err)
		}

		err = client.Auth(smtp.PlainAuth("", "someone", "a password", name))
		_ = client.Close()

		if heard := authenticated.Swap(0); (err == nil) != row.inside || (heard == 1) != row.inside {
			t.Errorf("over %s: %v, and the server heard %d clients authenticate; want it %t",
				row.over, err, heard, row.inside)
		}
	}
}

// TestADialerIsSafeForConcurrentUse: one Dialer makes many connections at
// once, each with its own handshake and the certificate asked for it.
func TestADialerIsSafeForConcurrentUse(t *testing.T) {
	t.Parallel()

	certificate, roots := rooted(t, nil)
	authority, clients := vouching(t)
	identity, serial := client(t, authority, tomorrow())

	asking := presents(certificate)
	asking.ClientAuth, asking.ClientCAs = tls.RequireAndVerifyClientCert, clients

	server := speak(t, asking)

	var asked atomic.Int32

	dialer := xhttp.NewDialer(xhttp.Config{Roots: roots, Identity: func() (*tls.Certificate, error) {
		asked.Add(1)

		return identity, nil
	}})

	const many = 16

	var group sync.WaitGroup

	for range many {
		group.Go(func() {
			conn, err := dialer.DialContext(t.Context(), "tcp", server.address)
			if err != nil {
				t.Errorf("one of %d dials at once: %v", many, err)

				return
			}

			defer func() { _ = conn.Close() }()

			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

			if greeting, err := bufio.NewReader(conn).ReadString('\n'); err != nil || greeting != serial+"\n" {
				t.Errorf("one of %d connections made at once was greeted %q, %v; want %s", many, greeting, err, serial)
			}
		})
	}

	group.Wait()

	if times, made := asked.Load(), server.connections.Load(); times != many || made != many {
		t.Errorf("%d dials at once asked for the certificate %d times, for %d connections", many, times, made)
	}
}

// TestADialersHandshakeThatFailsIsNamed: ErrHandshakeRefused for a server
// with nothing the level accepts and for one that speaks no TLS;
// ErrHandshakeInterrupted for a connection that ended; neither for a
// context that did.
func TestADialersHandshakeThatFailsIsNamed(t *testing.T) {
	t.Parallel()

	certificate, roots := rooted(t, nil)
	old := presents(certificate)
	old.MinVersion, old.MaxVersion = tls.VersionTLS12, tls.VersionTLS12

	refused := func(err error) bool {
		return errors.Is(err, xhttp.ErrHandshakeRefused) && !notTrusted(err) &&
			!errors.Is(err, xhttp.ErrIdentityRefused)
	}

	for name, row := range map[string]struct {
		address string
		is      func(error) bool
	}{
		"a server with TLS 1.2 alone": {address: speak(t, old).address, is: refused},
		"a server that speaks no TLS": {
			address: answeringEachConnection(t, func(conn net.Conn) {
				_, _ = io.WriteString(conn, "220 a server of another protocol\r\n")
				_, _ = io.Copy(io.Discard, conn)
			}),
			is: refused,
		},
		"a server that hangs up": {
			address: answeringEachConnection(t, func(net.Conn) {}),
			is: func(err error) bool {
				return errors.Is(err, xhttp.ErrHandshakeInterrupted) && !errors.Is(err, xhttp.ErrHandshakeRefused)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got, err := greeted(t, xhttp.Config{Roots: roots}, row.address); !row.is(err) {
				t.Errorf("the server greeted %q, %v; want the error of %s", got, err, name)
			}
		})
	}

	// A server that takes the connection and never answers the hello.
	silent := answeringEachConnection(t, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) })

	for name, row := range map[string]struct {
		bound func() (context.Context, context.CancelFunc)
		want  error
	}{
		"cancelled": {
			bound: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(t.Context())
				time.AfterFunc(200*time.Millisecond, cancel)

				return ctx, cancel
			},
			want: context.Canceled,
		},
		"past its deadline": {
			bound: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(t.Context(), 200*time.Millisecond)
			},
			want: context.DeadlineExceeded,
		},
	} {
		t.Run("a context "+name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := row.bound()
			defer cancel()

			started := time.Now()

			conn, err := xhttp.NewDialer(xhttp.Config{Roots: roots}).DialContext(ctx, "tcp", silent)
			if conn != nil || !errors.Is(err, row.want) || sentinel(err) {
				t.Errorf(
					"a connection %v and the error %v; want no connection, and the context's error alone",
					conn,
					err,
				)
			}

			if took := time.Since(started); took > 5*time.Second {
				t.Errorf("the dial ended %v after it began, under a context of 200ms", took)
			}
		})
	}
}

// TestADialersIdentity: a certificate there is none of is ErrIdentity; one
// the server refuses is ErrIdentityRefused, of DialContext with TLS 1.2 and
// of the first read with TLS 1.3; and a connection ends with the
// certificate presented on it.
func TestADialersIdentity(t *testing.T) {
	t.Parallel()

	certificate, roots := rooted(t, nil)
	authority, clients := vouching(t)
	stranger, _ := vouching(t)

	asking := func(version uint16, auth tls.ClientAuthType) *tls.Config {
		config := presents(certificate)
		config.MinVersion, config.MaxVersion = version, version
		config.ClientAuth, config.ClientCAs = auth, clients

		return config
	}

	t.Run("there is none", func(t *testing.T) {
		t.Parallel()

		server := speak(t, asking(tls.VersionTLS13, tls.RequireAndVerifyClientCert))
		config := xhttp.Config{Roots: roots, Identity: func() (*tls.Certificate, error) { return nil, errNoKey }}

		got, err := greeted(t, config, server.address)
		if !errors.Is(err, xhttp.ErrIdentity) || !errors.Is(err, errNoKey) ||
			errors.Is(err, xhttp.ErrHandshakeRefused) {
			t.Errorf("the server greeted %q, %v; want ErrIdentity around the function's error", got, err)
		}
	})

	unknown, _ := client(t, stranger, tomorrow())

	t.Run("refused with TLS 1.2", func(t *testing.T) {
		t.Parallel()

		server := speak(t, asking(tls.VersionTLS12, tls.RequireAndVerifyClientCert))
		config := xhttp.Config{Roots: roots, MinTLS: xhttp.AnyClassical, Identity: always(unknown)}

		conn, err := xhttp.NewDialer(config).DialContext(t.Context(), "tcp", server.address)
		if conn != nil || !errors.Is(err, xhttp.ErrIdentityRefused) || errors.Is(err, xhttp.ErrHandshakeRefused) {
			t.Errorf("a connection %v and the error %v; want no connection and ErrIdentityRefused", conn, err)
		}
	})

	t.Run("refused with TLS 1.3", func(t *testing.T) {
		t.Parallel()

		server := speak(t, asking(tls.VersionTLS13, tls.RequireAndVerifyClientCert))
		config := xhttp.Config{Roots: roots, Identity: always(unknown)}

		conn, err := xhttp.NewDialer(config).DialContext(t.Context(), "tcp", server.address)
		if err != nil {
			t.Fatalf(
				"the handshake, which TLS 1.3 ends for the client before the server has read its certificate: %v",
				err,
			)
		}

		defer func() { _ = conn.Close() }()

		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

		read, err := conn.Read(make([]byte, 1))
		if read != 0 || !errors.Is(err, xhttp.ErrIdentityRefused) || errors.Is(err, xhttp.ErrHandshakeRefused) {
			t.Errorf("read %d bytes and %v; want none and ErrIdentityRefused", read, err)
		}
	})

	t.Run("refused with TLS 1.3, read from the connection inside", func(t *testing.T) {
		t.Parallel()

		server := speak(t, asking(tls.VersionTLS13, tls.RequireAndVerifyClientCert))
		config := xhttp.Config{Roots: roots, Identity: always(unknown)}

		conn, err := xhttp.NewDialer(config).DialContext(t.Context(), "tcp", server.address)
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = conn.Close() }()

		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

		made, is := conn.(*xhttp.Conn)
		if !is || made.Conn == nil {
			t.Fatalf("the connection is a %T, want an *xhttp.Conn around a *tls.Conn", conn)
		}

		// What a library that asked for a *tls.Conn reads: crypto/tls's
		// error, with no name of this package's.
		read, err := made.Conn.Read(make([]byte, 1))

		remote, is := errors.AsType[*net.OpError](err)
		if read != 0 || !is || remote.Op != "remote error" || sentinel(err) {
			t.Errorf("read %d bytes and %v; want none and the server's alert as crypto/tls has it, unnamed", read, err)
		}
	})

	t.Run("that ends", func(t *testing.T) {
		t.Parallel()

		// A server that reads no date: what ends the connection is the
		// client.
		server := speak(t, asking(tls.VersionTLS13, tls.RequireAnyClientCert))
		brief, serial := client(t, authority, soon())
		config := xhttp.Config{Roots: roots, Identity: always(brief)}

		conn, err := xhttp.NewDialer(config).DialContext(t.Context(), "tcp", server.address)
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = conn.Close() }()

		started := time.Now()

		_ = conn.SetDeadline(started.Add(20 * time.Second))

		lines := bufio.NewReader(conn)

		greeting, err := lines.ReadString('\n')
		if err != nil || greeting != serial+"\n" {
			t.Fatalf("before its certificate ends the server greeted %q, %v; want %s", greeting, err, serial)
		}

		// Nothing more comes: the read waits until the certificate ends.
		_, err = lines.ReadString('\n')
		if !errors.Is(err, xhttp.ErrExpired) {
			t.Errorf("a read that waited past the certificate's end: %v, want ErrExpired", err)
		}

		if took := time.Since(started); took > 10*time.Second {
			t.Errorf(
				"the read ended %v after the connection was made, with a certificate four seconds from its end",
				took,
			)
		}

		if _, err = io.WriteString(conn, "late\n"); !errors.Is(err, xhttp.ErrExpired) {
			t.Errorf("a write past the certificate's end: %v, want ErrExpired", err)
		}
	})
}

// TestNewDialerPanicsOnWhatItCannotDo: on what a Config says of requests,
// and on what one cannot say together; and on nothing else.
func TestNewDialerPanicsOnWhatItCannotDo(t *testing.T) {
	t.Parallel()

	panics := func(config xhttp.Config) (panicked bool) {
		defer func() { panicked = recover() != nil }()

		xhttp.NewDialer(config)

		return false
	}

	pin := pinned(t, "device.test", strings.Repeat("ab", 32))
	authority := under(x509.NewCertPool(), anyone)
	identity := always(&tls.Certificate{})

	for name, config := range map[string]xhttp.Config{
		"a Proxy":                    {Proxy: http.ProxyFromEnvironment},
		"Cleartext":                  {Cleartext: true},
		"a UserAgent":                {UserAgent: "contract/1"},
		"a StallTimeout":             {StallTimeout: time.Second},
		"a StallTimeout of no limit": {StallTimeout: -1},
		"a Pin with Roots":           {Pin: pin, Roots: x509.NewCertPool()},
		"an Authority with Roots":    {Authority: authority, Roots: x509.NewCertPool()},
		"an Authority with a Pin":    {Authority: authority, Pin: pin},
		"Obsolete without a Pin":     {MinTLS: xhttp.Obsolete},
		"no such TLS level":          {MinTLS: xhttp.Obsolete + 1},
		"no such key level":          {MinKeys: xhttp.AnyKeys + 1},
	} {
		if !panics(config) {
			t.Errorf("%s: NewDialer did not panic", name)
		}
	}

	for name, config := range map[string]xhttp.Config{
		"the zero Config":               {},
		"Roots":                         {Roots: x509.NewCertPool()},
		"a Pin":                         {Pin: pin},
		"a Pin at Obsolete":             {Pin: pin, MinTLS: xhttp.Obsolete},
		"an Authority":                  {Authority: authority},
		"an Identity":                   {Identity: identity},
		"an Identity with a Pin":        {Identity: identity, Pin: pin},
		"an Identity with an Authority": {Identity: identity, Authority: authority},
		"offline, at the lowest levels": {Offline: true, MinTLS: xhttp.AnyClassical, MinKeys: xhttp.AnyKeys},
	} {
		if panics(config) {
			t.Errorf("%s: NewDialer panicked", name)
		}
	}
}
