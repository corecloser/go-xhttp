package xhttp_test

// The identity's contract, from xhttp's docs and from crypto/tls's for what
// a client presents (https://pkg.go.dev/crypto/tls#Config):
//   - a transport that has an Identity presents the certificate it returns
//     to a server that asks for one (crypto/tls, GetClientCertificate: "is
//     called when a server requests a certificate from a client"), over
//     HTTP/1 and HTTP/2, with the system's roots, with Roots and with a Pin;
//   - the function is called at every handshake: a certificate that changed
//     is the one the next connection presents, and a connection that is
//     kept is asked nothing;
//   - its error, no certificate and one that cannot be read are ErrIdentity,
//     which is no ErrHandshakeRefused, with the function's error in the
//     chain, and the server hears nothing of the request. So is a
//     certificate whose PrivateKey is not a crypto.Signer of its own key
//     (crypto, PublicKey: every public key of the standard library has an
//     Equal), under roots and under a Pin alike, and the server is shown no
//     certificate;
//   - a server that refuses the certificate, or wants one from a transport
//     that has none, is ErrIdentityRefused and no ErrHandshakeRefused,
//     whether it says so after the handshake (RFC 8446, 4.4.2.4: the server
//     MAY "abort the handshake with a bad_certificate alert", and by then
//     the client's side is done) or within it (TLS 1.2). But a server that
//     wants a certificate and is given none, with TLS 1.2, which has no
//     alert for that (RFC 5246, 7.4.6): it is ErrHandshakeRefused. And but
//     an alert that does not reach the caller: over HTTP/2, net/http keeps
//     nothing of one that comes before the first request is on its way,
//     and the error is then its own;
//   - such a transport takes no proxy, the environment's included, and
//     panics when it is made with a Proxy or with Cleartext;
//   - none of its connections outlives the certificate presented on it: an
//     exchange under way when the certificate ends fails with ErrExpired,
//     which is no ErrStalled, and the next request makes a connection and
//     asks the function again. A certificate that has ended already is
//     ErrExpired too, before the server has it. Under a Pin no date is
//     consulted, the client's own included;
//   - what holds of any transport holds of this one: Response.TLS, a pin
//     that does not match, a handshake that is refused or never answered, a
//     trace of the handshake, and a request for a websocket made over
//     HTTP/1.1 to a server that would speak HTTP/2.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

var errNoKey = errors.New("the key is not there")

// vouching makes an authority that signs the certificates of clients, and
// the pool that trusts it. Each has a name of its own: a server tells a
// client the names of the authorities it takes, and two of one name are one
// to whoever reads them.
func vouching(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "an authority of clients", SerialNumber: rand.Text()},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	return tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key, Leaf: leaf}, pool
}

// client makes a certificate for a client, signed by authority, that ends at
// expires, and returns it with its serial number as the server prints it. It
// is for authenticating a client, unless it is given another usage.
func client(
	t *testing.T,
	authority tls.Certificate,
	expires time.Time,
	usage ...x509.ExtKeyUsage,
) (*tls.Certificate, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return clientOf(t, authority, expires, key, usage...)
}

// clientOf is client, for a certificate of that key.
func clientOf(
	t *testing.T,
	authority tls.Certificate,
	expires time.Time,
	key crypto.Signer,
	usage ...x509.ExtKeyUsage,
) (*tls.Certificate, string) {
	t.Helper()

	if usage == nil {
		usage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "a client"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     expires,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usage,
	}

	encoded, err := x509.CreateCertificate(rand.Reader, template, authority.Leaf, key.Public(), authority.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}

	return &tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key, Leaf: leaf}, serial.String()
}

// careful is a listener whose connections the server closes as a careful
// one does: for writing first, and for good once the client has closed its
// side. A server that hangs up with what it was sent still unread resets
// the connection, and the last thing it said, an alert, may be lost with
// it: what a client makes of a refusal is tested on one that arrives.
type careful struct{ net.Listener }

func (l careful) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	return &closedWithCare{Conn: conn}, nil
}

type closedWithCare struct {
	net.Conn

	once sync.Once
}

func (c *closedWithCare) Close() error {
	var err error

	c.once.Do(func() {
		if half, tcp := c.Conn.(*net.TCPConn); tcp {
			_ = half.CloseWrite()
		}

		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = io.Copy(io.Discard, c.Conn)

		err = c.Conn.Close()
	})

	return err
}

// tomorrow is when a certificate ends that no test outlasts.
func tomorrow() time.Time { return time.Now().Add(24 * time.Hour) }

// demanding is a server that asks its clients for a certificate.
type demanding struct {
	address string
	roots   *x509.CertPool

	// connections is how many it accepted, gone how many of them have
	// ended, and requests how many it heard.
	connections, gone, requests atomic.Int32
}

// demand starts a server that completes a handshake only with a client whose
// certificate an authority of clients signed, and answers each request with
// the serial number of that certificate. It speaks HTTP/2 when major is 2,
// and what configure makes of its TLS.
func demand(
	t *testing.T,
	clients *x509.CertPool,
	major int,
	configure func(*tls.Config),
	handler http.HandlerFunc,
) *demanding {
	t.Helper()

	made := &demanding{}

	if handler == nil {
		handler = func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].SerialNumber.String())
		}
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		made.requests.Add(1)

		handler(w, r)
	}))

	server.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clients,
		MinVersion: tls.VersionTLS13,
	}

	if configure != nil {
		configure(server.TLS)
	}

	server.EnableHTTP2 = major == 2
	server.Listener = careful{server.Listener}
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state { //nolint:exhaustive // the two that are counted
		case http.StateNew:
			made.connections.Add(1)
		case http.StateClosed:
			made.gone.Add(1)
		}
	}

	startTLS(t, server)
	t.Cleanup(server.Close)

	made.address = server.URL
	made.roots = x509.NewCertPool()
	made.roots.AddCert(server.Certificate())

	return made
}

// answer is a response read to its end.
type answer struct {
	status, major int
	body          string
	state         *tls.ConnectionState
}

// ask makes one request and reads its response.
func ask(t *testing.T, through *http.Client, address string, headers ...string) (answer, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	for at := 0; at+1 < len(headers); at += 2 {
		req.Header.Set(headers[at], headers[at+1])
	}

	resp, err := through.Do(req)
	if err != nil {
		return answer{}, err
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)

	return answer{status: resp.StatusCode, major: resp.ProtoMajor, body: string(body), state: resp.TLS}, err
}

// always is an Identity that has one certificate.
func always(certificate *tls.Certificate) func() (*tls.Certificate, error) {
	return func() (*tls.Certificate, error) { return certificate, nil }
}

// eachVersion runs run for HTTP/1 and for HTTP/2.
func eachVersion(t *testing.T, run func(t *testing.T, major int)) {
	t.Helper()

	for name, major := range map[string]int{"HTTP/1": 1, "HTTP/2": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			run(t, major)
		})
	}
}

// TestAnIdentityIsPresented: the server sees the certificate the function
// returned, over the version of HTTP it speaks, and the response says what
// the connection was made with.
func TestAnIdentityIsPresented(t *testing.T) {
	t.Parallel()

	authority, clients := vouching(t)
	certificate, serial := client(t, authority, tomorrow())

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		server := demand(t, clients, major, nil, nil)

		got, err := ask(
			t,
			xhttp.NewClient(xhttp.Config{Roots: server.roots, Identity: always(certificate)}),
			server.address,
		)
		if err != nil {
			t.Fatal(err)
		}

		if got.status != http.StatusOK || got.body != serial {
			t.Errorf("the server answered %d and saw the certificate %q, want 200 and %s", got.status, got.body, serial)
		}

		if got.major != major {
			t.Errorf("the response came over HTTP/%d, want HTTP/%d", got.major, major)
		}

		if got.state == nil || len(got.state.PeerCertificates) == 0 || got.state.Version != tls.VersionTLS13 {
			t.Errorf(
				"Response.TLS = %+v, want the state of a TLS 1.3 connection with the server's certificate",
				got.state,
			)
		}
	})
}

// TestAnIdentityIsAskedAtEveryHandshake: once for a connection, whatever
// the requests it carries, and again for the next one, which presents the
// certificate there is by then.
func TestAnIdentityIsAskedAtEveryHandshake(t *testing.T) {
	t.Parallel()

	authority, clients := vouching(t)
	first, firstSerial := client(t, authority, tomorrow())
	renewed, renewedSerial := client(t, authority, tomorrow())

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		server := demand(t, clients, major, nil, nil)

		var (
			current atomic.Pointer[tls.Certificate]
			times   atomic.Int32
		)

		current.Store(first)

		through := xhttp.NewClient(xhttp.Config{
			Roots: server.roots,
			Identity: func() (*tls.Certificate, error) {
				times.Add(1)

				return current.Load(), nil
			},
		})

		for range 2 {
			if got, err := ask(t, through, server.address); err != nil || got.body != firstSerial {
				t.Fatalf("the server saw %q, %v; want the first certificate, %s", got.body, err, firstSerial)
			}
		}

		if times.Load() != 1 || server.connections.Load() != 1 {
			t.Fatalf("two requests: the function was asked %d times for %d connections, want 1 and 1",
				times.Load(), server.connections.Load())
		}

		current.Store(renewed)

		// Until the connection has gone: over HTTP/2 one is idle a moment
		// after its last response was read, and not at once.
		for deadline := time.Now().Add(10 * time.Second); server.gone.Load() == 0; time.Sleep(time.Millisecond) {
			through.CloseIdleConnections()

			if time.Now().After(deadline) {
				t.Fatal("the connection of the first two requests was never closed")
			}
		}

		if got, err := ask(t, through, server.address); err != nil || got.body != renewedSerial {
			t.Fatalf("on a new connection the server saw %q, %v; want the renewed certificate, %s",
				got.body, err, renewedSerial)
		}

		if times.Load() != 2 || server.connections.Load() != 2 {
			t.Errorf("a third request, on a new connection: asked %d times for %d connections, want 2 and 2",
				times.Load(), server.connections.Load())
		}
	})
}

// TestAnIdentityGoesWithAPin: a server known by its certificate alone is
// presented the client's, and no date is consulted there, the client's
// certificate's no more than the server's: one that ended yesterday is
// presented, and its connection kept.
func TestAnIdentityGoesWithAPin(t *testing.T) {
	t.Parallel()

	authority, _ := vouching(t)
	ended, serial := client(t, authority, time.Now().Add(-24*time.Hour))

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		certificate, fingerprint := device(t, nil)

		var connections atomic.Int32

		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].SerialNumber.String())
		}))
		server.TLS = &tls.Config{
			Certificates: []tls.Certificate{certificate},
			// Any certificate, as a server that knows its clients by their
			// keys asks for one.
			ClientAuth: tls.RequireAnyClientCert,
			MinVersion: tls.VersionTLS13,
		}
		server.EnableHTTP2 = major == 2
		server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		}
		server.StartTLS()
		t.Cleanup(server.Close)

		host := strings.TrimPrefix(server.URL, "https://")
		through := xhttp.NewClient(xhttp.Config{Pin: pinned(t, host, fingerprint), Identity: always(ended)})

		for range 2 {
			got, err := ask(t, through, server.URL)
			if err != nil || got.body != serial || got.major != major {
				t.Fatalf("a pinned server that asks for a certificate saw %q over HTTP/%d, %v; want %s over HTTP/%d",
					got.body, got.major, err, serial, major)
			}
		}

		if connections.Load() != 1 {
			t.Errorf("two requests made %d connections under a certificate that has ended, want the 1 a pin keeps",
				connections.Load())
		}

		// The pin is still what the server is held to.
		other := sha256.Sum256([]byte("another certificate"))

		mismatched := xhttp.NewClient(xhttp.Config{
			Pin:      pinned(t, host, hex.EncodeToString(other[:])),
			Identity: always(ended),
		})

		if _, err := ask(t, mismatched, server.URL); !errors.Is(err, xhttp.ErrPinMismatch) {
			t.Errorf("another certificate than the pinned one, with an Identity: %v, want ErrPinMismatch", err)
		}
	})
}

// TestAnIdentityThatFails: the function's error, no certificate, and one
// that cannot be read are each ErrIdentity and no refusal of the server's,
// and the server hears no request.
func TestAnIdentityThatFails(t *testing.T) {
	t.Parallel()

	_, clients := vouching(t)

	for name, identity := range map[string]func() (*tls.Certificate, error){
		"an error":               func() (*tls.Certificate, error) { return nil, errNoKey },
		"no certificate":         func() (*tls.Certificate, error) { return nil, nil }, //nolint:nilnil // the case
		"an empty certificate":   always(&tls.Certificate{}),
		"what is no certificate": always(&tls.Certificate{Certificate: [][]byte{[]byte("no certificate")}}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			eachVersion(t, func(t *testing.T, major int) {
				t.Helper()

				server := demand(t, clients, major, nil, nil)

				_, err := ask(t, xhttp.NewClient(xhttp.Config{Roots: server.roots, Identity: identity}), server.address)
				if !errors.Is(err, xhttp.ErrIdentity) || errors.Is(err, xhttp.ErrHandshakeRefused) ||
					errors.Is(err, xhttp.ErrIdentityRefused) {
					t.Errorf("%v, want ErrIdentity and no refusal", err)
				}

				if name == "an error" && !errors.Is(err, errNoKey) {
					t.Errorf("the function's own error is not in the chain of %v", err)
				}

				if heard := server.requests.Load(); heard != 0 {
					t.Errorf("the server heard %d requests", heard)
				}
			})
		})
	}
}

// witness starts a TLS server of that version that asks each client for a
// certificate and takes any. For each connection, once the handshake has
// ended on its side however it ended, it tells how many certificates the
// client showed it.
func witness(t *testing.T, certificate tls.Certificate, version uint16) (string, <-chan int) {
	t.Helper()

	shown := make(chan int, 1)

	address := answeringEachConnection(t, func(conn net.Conn) {
		var seen int

		secured := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   version,
			MaxVersion:   version,
			ClientAuth:   tls.RequireAnyClientCert,
			VerifyPeerCertificate: func(presented [][]byte, _ [][]*x509.Certificate) error {
				seen += len(presented)

				return nil
			},
		})

		// Its error is the client's to tell.
		_ = secured.HandshakeContext(t.Context())

		select {
		case shown <- seen:
		case <-t.Context().Done():
		}
	})

	return address, shown
}

// unpresented fails the test unless err is ErrIdentity and no refusal, of a
// handshake whose server tells on shown that it was shown no certificate.
func unpresented(t *testing.T, name string, err error, shown <-chan int) {
	t.Helper()

	if !errors.Is(err, xhttp.ErrIdentity) || errors.Is(err, xhttp.ErrHandshakeRefused) ||
		errors.Is(err, xhttp.ErrIdentityRefused) {
		t.Errorf("%s: %v, want ErrIdentity and no refusal", name, err)
	}

	select {
	case seen := <-shown:
		if seen != 0 {
			t.Errorf("%s: the server was shown %d certificates, want none", name, seen)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: the server never told of its handshake", name)
	}
}

// uncompared is a key whose public half is none the standard library
// compares with a certificate's.
type uncompared struct{ crypto.Signer }

func (uncompared) Public() crypto.PublicKey { return "a public key" }

// TestAnIdentityWithoutItsKey: what is no certificate, and a certificate
// whose PrivateKey is not a signer of the certificate's own key, are each
// ErrIdentity and no refusal of the server's; under roots and under a pin,
// with TLS 1.2 and 1.3, of a transport and of a dialer; and the server is
// shown no certificate.
func TestAnIdentityWithoutItsKey(t *testing.T) {
	t.Parallel()

	authority, _ := vouching(t)
	mine, _ := client(t, authority, tomorrow())
	another, _ := client(t, authority, tomorrow())
	certificate, roots := rooted(t, nil)

	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	own, signs := mine.PrivateKey.(crypto.Signer)
	if !signs {
		t.Fatalf("the client's key is a %T, want a crypto.Signer", mine.PrivateKey)
	}

	for name, given := range map[string]*tls.Certificate{
		"what is no certificate": {
			Certificate: [][]byte{[]byte("no certificate")}, PrivateKey: mine.PrivateKey,
		},
		"no key":                         {Certificate: mine.Certificate},
		"a key that signs nothing":       {Certificate: mine.Certificate, PrivateKey: "a key"},
		"the key of another certificate": {Certificate: mine.Certificate, PrivateKey: another.PrivateKey},
		"a key of another kind":          {Certificate: mine.Certificate, PrivateKey: edwards},
		"a key that cannot be compared":  {Certificate: mine.Certificate, PrivateKey: uncompared{own}},
		// The certificate the program read is the one the key is held to.
		"the key of another, and the certificate read": {
			Certificate: mine.Certificate, PrivateKey: another.PrivateKey, Leaf: mine.Leaf,
		},
		// And not one it read that is not the one presented.
		"the key of another, and that other's certificate read": {
			Certificate: mine.Certificate, PrivateKey: another.PrivateKey, Leaf: another.Leaf,
		},
	} {
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(name+", "+tls.VersionName(version), func(t *testing.T) {
				t.Parallel()

				address, shown := witness(t, certificate, version)

				for known, config := range map[string]xhttp.Config{
					"roots": {Roots: roots, MinTLS: xhttp.AnyClassical, Identity: always(given)},
					"a pin": {
						Pin: pinned(t, address, fingerprinted(certificate)), MinTLS: xhttp.AnyClassical, Identity: always(given),
					},
				} {
					_, failed := ask(t, xhttp.NewClient(config), "https://"+address)
					unpresented(t, known+", a transport", failed, shown)

					conn, failed := xhttp.NewDialer(config).DialContext(t.Context(), "tcp", address)
					if conn != nil {
						_ = conn.Close()
					}

					unpresented(t, known+", a dialer", failed, shown)
				}
			})
		}
	}
}

// overheard is a connection that keeps what is read from it.
type overheard struct {
	net.Conn

	read *bytes.Buffer
}

func (c overheard) Read(into []byte) (int, error) {
	read, err := c.Conn.Read(into)
	c.read.Write(into[:read])

	return read, err
}

// TestAnIdentityWhoseKeyDoesNotSignInTheHandshake: a certificate whose key
// has no signature for the handshake the server chose, an ML-DSA one with
// TLS 1.2, is ErrIdentity and no refusal of the server's, and the
// certificate is in nothing the server reads, where a client's certificate
// is not enciphered; under roots and under a pin, of a transport and of a
// dialer. With TLS 1.3 the same certificate is presented.
func TestAnIdentityWhoseKeyDoesNotSignInTheHandshake(t *testing.T) {
	t.Parallel()

	authority, _ := vouching(t)
	certificate, roots := rooted(t, nil)

	lattice, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}

	mine, _ := clientOf(t, authority, tomorrow(), lattice)

	configs := func(address string) map[string]xhttp.Config {
		return map[string]xhttp.Config{
			"roots": {Roots: roots, MinTLS: xhttp.AnyClassical, Identity: always(mine)},
			"a pin": {
				Pin: pinned(t, address, fingerprinted(certificate)), MinTLS: xhttp.AnyClassical, Identity: always(mine),
			},
		}
	}

	t.Run("TLS 1.2", func(t *testing.T) {
		t.Parallel()

		// What the server read of each connection, once its handshake has
		// ended on its side.
		heard := make(chan []byte, 1)

		address := answeringEachConnection(t, func(conn net.Conn) {
			var read bytes.Buffer

			secured := tls.Server(overheard{Conn: conn, read: &read}, &tls.Config{
				Certificates: []tls.Certificate{certificate},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				ClientAuth:   tls.RequireAnyClientCert,
			})

			// Its error is the client's to tell.
			_ = secured.HandshakeContext(t.Context())

			select {
			case heard <- read.Bytes():
			case <-t.Context().Done():
			}
		})

		kept := func(name string, err error) {
			t.Helper()

			if !errors.Is(err, xhttp.ErrIdentity) || errors.Is(err, xhttp.ErrHandshakeRefused) ||
				errors.Is(err, xhttp.ErrIdentityRefused) {
				t.Errorf("%s: %v, want ErrIdentity and no refusal", name, err)
			}

			select {
			case read := <-heard:
				if bytes.Contains(read, mine.Certificate[0]) {
					t.Errorf("%s: the certificate is in what the server read", name)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("%s: the server never told of its handshake", name)
			}
		}

		for known, config := range configs(address) {
			_, failed := ask(t, xhttp.NewClient(config), "https://"+address)
			kept(known+", a transport", failed)

			conn, failed := xhttp.NewDialer(config).DialContext(t.Context(), "tcp", address)
			if conn != nil {
				_ = conn.Close()
			}

			kept(known+", a dialer", failed)
		}
	})

	t.Run("TLS 1.3", func(t *testing.T) {
		t.Parallel()

		address, shown := witness(t, certificate, tls.VersionTLS13)

		for known, config := range configs(address) {
			conn, err := xhttp.NewDialer(config).DialContext(t.Context(), "tcp", address)
			if err != nil {
				t.Fatalf("%s: %v, want a connection", known, err)
			}

			_ = conn.Close()

			select {
			case seen := <-shown:
				if seen != 1 {
					t.Errorf("%s: the server was shown %d certificates, want one", known, seen)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("%s: the server never told of its handshake", known)
			}
		}
	})
}

// TestAServerThatRefusesTheCertificate: a certificate of an authority the
// server does not know, one that is not a client's, none where one is
// wanted, and under a pin one that has ended, are each ErrIdentityRefused, which is no ErrHandshakeRefused,
// with the server's alert in the chain; over both versions of HTTP, and
// with TLS 1.2, where the server says so within the handshake.
func TestAServerThatRefusesTheCertificate(t *testing.T) {
	t.Parallel()

	authority, clients := vouching(t)
	stranger, _ := vouching(t)
	unknown, _ := client(t, stranger, tomorrow())
	ended, _ := client(t, authority, time.Now().Add(-24*time.Hour))
	// A certificate for a server, which no server takes of a client.
	misused, _ := client(t, authority, tomorrow(), x509.ExtKeyUsageServerAuth)

	alerted := func(err error) bool {
		alert, found := errors.AsType[*net.OpError](err)

		return found && alert.Op == "remote error"
	}

	refused := func(t *testing.T, major int, name string, err error) {
		t.Helper()

		// net/http's HTTP/2 keeps nothing of an alert that comes before the
		// first request is on its way: the error is then its own, with no
		// alert in it, and no refusal of a handshake for all that.
		if major == 2 && !alerted(err) {
			if err == nil || errors.Is(err, xhttp.ErrHandshakeRefused) || errors.Is(err, xhttp.ErrIdentityRefused) {
				t.Errorf("%s, over HTTP/2 with no alert: %v, want net/http's own error", name, err)
			}

			return
		}

		if !errors.Is(err, xhttp.ErrIdentityRefused) || errors.Is(err, xhttp.ErrHandshakeRefused) || !alerted(err) {
			t.Errorf("%s: %v, want ErrIdentityRefused with the server's alert, and no ErrHandshakeRefused", name, err)
		}
	}

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		server := demand(t, clients, major, nil, nil)

		_, err := ask(t, xhttp.NewClient(xhttp.Config{Roots: server.roots, Identity: always(unknown)}), server.address)
		refused(t, major, "a certificate of an authority the server does not know", err)

		_, err = ask(t, xhttp.NewClient(xhttp.Config{Roots: server.roots, Identity: always(misused)}), server.address)
		refused(t, major, "a certificate that is not a client's", err)

		_, err = ask(t, xhttp.NewClient(xhttp.Config{Roots: server.roots}), server.address)
		refused(t, major, "no certificate, from a transport that has no Identity", err)

		// Under a pin the transport presents a certificate whatever its
		// dates, and it is the server that says it has ended.
		certificate, fingerprint := device(t, nil)

		pinnedServer := httptest.NewUnstartedServer(http.HandlerFunc(ok))
		pinnedServer.TLS = &tls.Config{
			Certificates: []tls.Certificate{certificate},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clients,
			MinVersion:   tls.VersionTLS13,
		}
		pinnedServer.EnableHTTP2 = major == 2
		pinnedServer.Listener = careful{pinnedServer.Listener}
		pinnedServer.StartTLS()
		t.Cleanup(pinnedServer.Close)

		pin := pinned(t, strings.TrimPrefix(pinnedServer.URL, "https://"), fingerprint)

		_, err = ask(t, xhttp.NewClient(xhttp.Config{Pin: pin, Identity: always(ended)}), pinnedServer.URL)
		refused(t, major, "a certificate that has ended, to a pinned server that reads its dates", err)

		if heard := server.requests.Load(); heard != 0 {
			t.Errorf("the server heard %d requests of clients it refused", heard)
		}
	})

	t.Run("TLS 1.2", func(t *testing.T) {
		t.Parallel()

		server := demand(t, clients, 1, func(config *tls.Config) {
			config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		}, nil)

		with := xhttp.Config{MinTLS: xhttp.AnyClassical, Roots: server.roots, Identity: always(unknown)}

		_, err := ask(t, xhttp.NewClient(with), server.address)
		refused(t, 1, "a certificate of an authority the server does not know, within the handshake", err)

		// TLS 1.2 has no alert for a certificate that is missing (RFC 5246,
		// 7.4.6: the server "MAY respond with a fatal handshake_failure
		// alert"): the server says what it says of any handshake it
		// refuses, and that is all a client can make of it.
		_, err = ask(t, xhttp.NewClient(xhttp.Config{MinTLS: xhttp.AnyClassical, Roots: server.roots}), server.address)
		if !errors.Is(err, xhttp.ErrHandshakeRefused) || errors.Is(err, xhttp.ErrIdentityRefused) {
			t.Errorf("no certificate, with TLS 1.2: %v, want ErrHandshakeRefused and no ErrIdentityRefused", err)
		}
	})
}

// TestAnIdentityExcludesAProxyAndCleartext: with an Identity, a Proxy and
// Cleartext each panic when the transport is made; Roots, a Pin and the
// rest do not.
func TestAnIdentityExcludesAProxyAndCleartext(t *testing.T) {
	t.Parallel()

	panics := func(config xhttp.Config) (panicked bool) {
		defer func() { panicked = recover() != nil }()

		xhttp.NewTransport(config)

		return false
	}

	identity := always(&tls.Certificate{})

	for name, with := range map[string]func(*xhttp.Config){
		"a Proxy":   func(config *xhttp.Config) { config.Proxy = http.ProxyFromEnvironment },
		"Cleartext": func(config *xhttp.Config) { config.Cleartext = true },
	} {
		excluded := xhttp.Config{Identity: identity}
		with(&excluded)

		if !panics(excluded) {
			t.Errorf("an Identity with %s: NewTransport did not panic", name)
		}
	}

	pin := pinned(t, "device.test", strings.Repeat("ab", sha256.Size))

	for name, config := range map[string]xhttp.Config{
		"alone":      {Identity: identity},
		"with Roots": {Identity: identity, Roots: x509.NewCertPool()},
		"with a Pin": {Identity: identity, Pin: pin},
		"with the rest": {
			Identity: identity, MinTLS: xhttp.AnyClassical, UserAgent: "contract/1", StallTimeout: -1, Offline: true,
		},
	} {
		if panics(config) {
			t.Errorf("an Identity %s: NewTransport panicked", name)
		}
	}
}

// TestATransportWithAnIdentityTakesNoProxy: the environment's proxy is not
// asked. As for a pinned transport, the request is made by this test binary
// run again, with an environment of its own, for an address where nothing
// answers.
func TestATransportWithAnIdentityTakesNoProxy(t *testing.T) {
	t.Parallel()

	const target = "XHTTP_TEST_IDENTIFIED"

	if server := os.Getenv(target); server != "" {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		through := xhttp.NewClient(xhttp.Config{Identity: always(&tls.Certificate{})})

		if _, err := get(ctx, t, through, (&url.URL{Scheme: "https", Host: server}).String()); err == nil {
			t.Error("a request for an address where nothing answers was answered")
		}

		return
	}

	proxy := proxying(t, false)

	again := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestATransportWithAnIdentityTakesNoProxy$")

	again.Env = append(os.Environ(),
		"HTTPS_PROXY="+proxy.server.URL, "https_proxy="+proxy.server.URL,
		"NO_PROXY=", "no_proxy=",
		target+"=192.0.2.1",
	)

	if output, err := again.CombinedOutput(); err != nil {
		t.Fatalf("the second run: %v\n%s", err, output)
	}

	if seen := proxy.took(); len(seen) != 0 {
		t.Errorf("the proxy the environment names was asked %+v by a transport with an Identity", seen)
	}
}

// soon is when a certificate ends that a test waits out. A certificate's
// dates are whole seconds: this one ends between three and four seconds
// from now. A test has an answer on it before it ends, which takes a third
// of a second on a machine that runs every other test at once under the
// race detector, and more than one on a machine that has much else to do.
func soon() time.Time { return time.Now().Add(4 * time.Second) }

// TestAConnectionEndsWithItsCertificate: a connection that is kept ends
// when the certificate presented on it does, and the next request makes a
// new one, with the certificate there is by then.
func TestAConnectionEndsWithItsCertificate(t *testing.T) {
	t.Parallel()

	authority, clients := vouching(t)

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		// A server that reads no date: what ends the connection is the
		// client.
		server := demand(t, clients, major, func(config *tls.Config) {
			config.ClientAuth = tls.RequireAnyClientCert
		}, nil)

		// The brief one last: its time runs from here.
		renewed, renewedSerial := client(t, authority, tomorrow())
		brief, briefSerial := client(t, authority, soon())

		var (
			current atomic.Pointer[tls.Certificate]
			times   atomic.Int32
		)

		current.Store(brief)

		through := xhttp.NewClient(xhttp.Config{
			Roots: server.roots,
			Identity: func() (*tls.Certificate, error) {
				times.Add(1)

				return current.Load(), nil
			},
		})

		if got, err := ask(t, through, server.address); err != nil || got.body != briefSerial {
			t.Fatalf("before its certificate ends the server saw %q, %v; want %s", got.body, err, briefSerial)
		}

		current.Store(renewed)

		// Past the end, by more than a clock is off by.
		time.Sleep(time.Until(brief.Leaf.NotAfter) + 300*time.Millisecond)

		got, err := ask(t, through, server.address)
		if err != nil || got.body != renewedSerial {
			t.Fatalf("after the certificate ended the server saw %q, %v; want the renewed one, %s",
				got.body, err, renewedSerial)
		}

		if times.Load() != 2 || server.connections.Load() != 2 {
			t.Errorf("the function was asked %d times for %d connections, want 2 and 2: one for each certificate",
				times.Load(), server.connections.Load())
		}
	})
}

// TestAnExchangeUnderWayWhenTheCertificateEnds: it fails with ErrExpired,
// which is no stall and no error of the caller's context, when the
// certificate ends before the response begins and when it ends in the
// middle of the response's body.
func TestAnExchangeUnderWayWhenTheCertificateEnds(t *testing.T) {
	t.Parallel()

	authority, clients := vouching(t)

	expired := func(t *testing.T, where string, err error) {
		t.Helper()

		if !errors.Is(err, xhttp.ErrExpired) || errors.Is(err, xhttp.ErrStalled) ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v, want ErrExpired and nothing else of the package's or the context's", where, err)
		}
	}

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		release := make(chan struct{})

		t.Cleanup(func() { close(release) })

		server := demand(t, clients, major, func(config *tls.Config) {
			config.ClientAuth = tls.RequireAnyClientCert
		}, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/body" {
				_, _ = io.WriteString(w, "first")
				_ = http.NewResponseController(w).Flush()
			}

			select {
			case <-release:
			case <-r.Context().Done():
			}
		})

		for _, path := range []string{"/", "/body"} {
			brief, _ := client(t, authority, soon())

			through := xhttp.NewClient(xhttp.Config{Roots: server.roots, Identity: always(brief)})

			started := time.Now()

			got, err := ask(t, through, server.address+path)
			expired(t, "a request for "+path, err)

			if path == "/body" && got.body != "first" {
				t.Errorf("of the body before the certificate ended, %q was read, want what the server sent", got.body)
			}

			if took := time.Since(started); took > 10*time.Second {
				t.Errorf(
					"a request for %s ended %v after it began, with a certificate four seconds from its end",
					path,
					took,
				)
			}
		}
	})
}

// TestACertificateThatHasEndedIsNotPresented: without a pin, a certificate
// whose end has come fails the handshake with ErrExpired, and the server
// hears no request.
func TestACertificateThatHasEndedIsNotPresented(t *testing.T) {
	t.Parallel()

	authority, clients := vouching(t)
	ended, _ := client(t, authority, time.Now().Add(-time.Hour))

	server := demand(t, clients, 1, nil, nil)

	_, err := ask(t, xhttp.NewClient(xhttp.Config{Roots: server.roots, Identity: always(ended)}), server.address)
	if !errors.Is(err, xhttp.ErrExpired) || errors.Is(err, xhttp.ErrHandshakeRefused) ||
		errors.Is(err, xhttp.ErrIdentityRefused) {
		t.Errorf("%v, want ErrExpired and no refusal", err)
	}

	if heard := server.requests.Load(); heard != 0 {
		t.Errorf("the server heard %d requests", heard)
	}
}

// TestWhatHoldsOfAnyTransportHoldsWithAnIdentity: a handshake a server
// refuses for the level is ErrHandshakeRefused; one it never answers ends
// after the ten seconds a handshake is given, in a timeout that is no
// refusal; and the caller's own trace is told of a handshake that failed.
func TestWhatHoldsOfAnyTransportHoldsWithAnIdentity(t *testing.T) {
	t.Parallel()

	authority, _ := vouching(t)
	certificate, _ := client(t, authority, tomorrow())

	t.Run("a server with no TLS 1.3", func(t *testing.T) {
		t.Parallel()

		server, roots := secure(t, ok, func(config *tls.Config) { config.MaxVersion = tls.VersionTLS12 })

		var (
			mu     sync.Mutex
			traced []error
			began  int
		)

		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
			TLSHandshakeStart: func() {
				mu.Lock()
				defer mu.Unlock()

				began++
			},
			TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
				mu.Lock()
				defer mu.Unlock()

				traced = append(traced, err)
			},
		})

		_, err := get(ctx, t, xhttp.NewClient(xhttp.Config{Roots: roots, Identity: always(certificate)}), server.URL)
		if !errors.Is(err, xhttp.ErrHandshakeRefused) {
			t.Errorf("a TLS 1.2 server at the baseline, with an Identity: %v, want ErrHandshakeRefused", err)
		}

		mu.Lock()
		defer mu.Unlock()

		if began != 1 || len(traced) != 1 || traced[0] == nil || !errors.Is(err, traced[0]) {
			t.Errorf("the caller's trace saw %d handshakes begin and end in %v, want one, in the error of %v",
				began, traced, err)
		}
	})

	t.Run("a server that never answers", func(t *testing.T) {
		t.Parallel()

		silent := "https://" + answeringEachConnection(t, func(conn net.Conn) {
			_, _ = io.Copy(io.Discard, conn)
		})

		started := time.Now()

		_, err := get(t.Context(), t, xhttp.NewClient(xhttp.Config{Identity: always(certificate)}), silent)

		timeout, timed := errors.AsType[net.Error](err)
		if !timed || !timeout.Timeout() || errors.Is(err, xhttp.ErrHandshakeRefused) {
			t.Errorf("%v, want a timeout that is no refusal", err)
		}

		if took := time.Since(started); took < 9*time.Second || took > 20*time.Second {
			t.Errorf("the handshake was given up after %v, want the ten seconds one is given", took)
		}
	})

	t.Run("a handshake that works", func(t *testing.T) {
		t.Parallel()

		_, clients := vouching(t)
		server := demand(t, clients, 2, func(config *tls.Config) { config.ClientAuth = tls.RequireAnyClientCert }, nil)

		var began, ended atomic.Int32

		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
			TLSHandshakeStart: func() { began.Add(1) },
			TLSHandshakeDone: func(state tls.ConnectionState, err error) {
				if err == nil && state.HandshakeComplete {
					ended.Add(1)
				}
			},
		})

		through := xhttp.NewClient(xhttp.Config{Roots: server.roots, Identity: always(certificate)})

		if status, err := get(ctx, t, through, server.address); err != nil || status != http.StatusOK {
			t.Fatalf("%d, %v", status, err)
		}

		if began.Load() != 1 || ended.Load() != 1 {
			t.Errorf("the caller's trace saw %d handshakes begin and %d end well, want one of each",
				began.Load(), ended.Load())
		}
	})
}

// TestAWebsocketIsAskedOverHTTP1WithAnIdentity: a server that speaks HTTP/2
// is asked for a websocket over HTTP/1.1, as net/http asks under any
// transport, and for anything else over HTTP/2.
func TestAWebsocketIsAskedOverHTTP1WithAnIdentity(t *testing.T) {
	t.Parallel()

	authority, clients := vouching(t)
	certificate, _ := client(t, authority, tomorrow())

	server := demand(t, clients, 2, nil, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	})

	config := xhttp.Config{Roots: server.roots, Identity: always(certificate)}

	got, err := ask(t, xhttp.NewClient(config), server.address, "Connection", "Upgrade", "Upgrade", "websocket")
	if err != nil || got.body != "HTTP/1.1" {
		t.Errorf("a request for a websocket was made over %q, %v; want HTTP/1.1", got.body, err)
	}

	if got, err = ask(t, xhttp.NewClient(config), server.address); err != nil || got.body != "HTTP/2.0" {
		t.Errorf("a request for no websocket was made over %q, %v; want HTTP/2.0", got.body, err)
	}

	// The same, of a transport with no Identity, which net/http dials for.
	plain := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	}))
	plain.EnableHTTP2 = true
	startTLS(t, plain)
	t.Cleanup(plain.Close)

	roots := x509.NewCertPool()
	roots.AddCert(plain.Certificate())

	got, err = ask(
		t,
		xhttp.NewClient(xhttp.Config{Roots: roots}),
		plain.URL,
		"Connection",
		"Upgrade",
		"Upgrade",
		"websocket",
	)
	if err != nil || got.body != "HTTP/1.1" {
		t.Errorf("with no Identity, a request for a websocket was made over %q, %v; want HTTP/1.1", got.body, err)
	}
}
