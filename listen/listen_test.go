package listen_test

// The listener's contract, from its own documentation, from crypto/tls's
// for what a server can hold a client to
// (https://pkg.go.dev/crypto/tls#Config: ClientAuth, GetCertificate,
// VerifyConnection) and from net/http's for a listener of TLS connections
// (https://pkg.go.dev/net/http#Server.Serve):
//   - New wraps a listener: its address, its errors and its closing are
//     that listener's, and a connection it returns is a *tls.Conn whose
//     handshake is not made yet, so that a client that says nothing holds
//     no other up. It panics on no listener, no Identity, neither or both
//     of Authority and Keys, and a level there is none of;
//   - Identity is asked at every handshake, for a client that names a
//     server and for one that names none: a certificate that was renewed is
//     the one presented from then on. An error, and no certificate, fail
//     the handshake and are written to the server's ErrorLog;
//   - under an Authority, a client is served when its certificate chains
//     to the roots of the moment through what it presents, is within its
//     dates, is one for authenticating a client, and bears exactly one URI
//     that reads back as written and that the authority's function
//     accepts, which is asked last and handed a copy; over HTTP/1 and
//     HTTP/2. Any other client is sent the alert "bad certificate", or
//     "certificate required" when it presented none (RFC 8446, 6.2), hears
//     nothing of a handler, and has the reason written to the ErrorLog;
//   - under an Authority no connection outlives the client's certificate,
//     nor the one the listener presented on it: the first to end closes
//     it, and the next connection asks for the certificates there are then.
//     Over HTTP/2 as over HTTP/1, the handler of an exchange under way is
//     told by its request's context;
//   - the time the server gives a handshake is the least of its
//     ReadHeaderTimeout, ReadTimeout and WriteTimeout, and no limit when it
//     sets none. It still ends a handshake, though the end of a certificate
//     becomes known in the middle of it;
//   - under Keys, a client is served when the function returns nil for the
//     public key of the certificate it presented, whatever that certificate
//     says; the function is asked at every handshake. No date is consulted,
//     the listener's own certificate's included;
//   - a client that presents a certificate and does not hold its key is
//     not served, whatever was said of the certificate;
//   - the level is a transport's: StrongestPostQuantum takes the key exchange of
//     P-384 with ML-KEM-1024 and no other, AnyPostQuantum the other hybrids as
//     well, StrongClassical P-384 and P-521 alone as well, and AnyClassical what Go
//     does, an exchange of 256 bits alone and TLS 1.2 included;
//   - no session is resumed, and no ticket given for one: every connection
//     presents its certificates;
//   - the two sides of this module meet: a transport with an Authority and
//     an Identity, and one with a pin of the server's key and an Identity.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
	"go.farcloser.world/xhttp/listen"
)

const (
	// web is the URI the clients of these tests are known by, and billing
	// the server's.
	web     = "spiffe://example.org/web"
	billing = "spiffe://example.org/billing"
)

var (
	errNotWeb   = errors.New("not the web front")
	errNoKey    = errors.New("the key is not there")
	errStranger = errors.New("a key the program does not know")
)

// tomorrow is when a certificate ends that no test outlasts, and yesterday
// when one ended that is out of its dates.
func tomorrow() time.Time  { return time.Now().Add(24 * time.Hour) }
func yesterday() time.Time { return time.Now().Add(-24 * time.Hour) }

// soon is when a certificate ends that a test waits for. A certificate
// says its end to the second, so one that ends at soon is good for two
// seconds at least.
func soon() time.Time { return time.Now().Add(3 * time.Second) }

// named is the URIs of a certificate.
func named(t *testing.T, written ...string) []*url.URL {
	t.Helper()

	var parsed []*url.URL

	for _, one := range written {
		identity, err := url.Parse(one)
		if err != nil {
			t.Fatal(err)
		}

		parsed = append(parsed, identity)
	}

	return parsed
}

// made signs template with the key of parent, or with its own when there is
// no parent, around a new key.
func made(t *testing.T, template *x509.Certificate, parent *tls.Certificate) *tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return around(t, key, template, parent)
}

// around is made, around a key it is given.
func around(t *testing.T, key crypto.Signer, template *x509.Certificate, parent *tls.Certificate) *tls.Certificate {
	t.Helper()

	var err error

	if template.SerialNumber, err = rand.Int(rand.Reader, big.NewInt(1<<62)); err != nil {
		t.Fatal(err)
	}

	issuer, signer := template, key
	if parent != nil {
		issuer, signer = parent.Leaf, parent.PrivateKey.(crypto.Signer)
	}

	encoded, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}

	certificate := &tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key, Leaf: leaf}

	// What a peer presents above its own certificate: every signer up to
	// the root, which it leaves out.
	if parent != nil && !bytes.Equal(parent.Leaf.RawIssuer, parent.Leaf.RawSubject) {
		certificate.Certificate = append(certificate.Certificate, parent.Certificate...)
	}

	return certificate
}

// root makes an authority, and the pool that trusts it.
func root(t *testing.T) (*tls.Certificate, *x509.CertPool) {
	t.Helper()

	authority := made(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "an authority"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              tomorrow(),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil)

	pool := x509.NewCertPool()
	pool.AddCert(authority.Leaf)

	return authority, pool
}

// client makes the certificate of a client of authority: for authenticating
// a client, in date until tomorrow, bearing the one URI web, unless change
// says otherwise.
func client(t *testing.T, authority *tls.Certificate, change func(*x509.Certificate)) *tls.Certificate {
	t.Helper()

	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "a client"},
		NotBefore:   time.Now().Add(-48 * time.Hour),
		NotAfter:    tomorrow(),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        named(t, web),
	}

	if change != nil {
		change(template)
	}

	return made(t, template, authority)
}

// server makes the certificate of a server of authority, which ends at
// expires: for authenticating a server, bearing the one URI billing and no
// host name.
func server(t *testing.T, authority *tls.Certificate, expires time.Time) *tls.Certificate {
	t.Helper()

	return made(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "a server"},
		NotBefore:   time.Now().Add(-48 * time.Hour),
		NotAfter:    expires,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		URIs:        named(t, billing),
	}, authority)
}

// bare is what a peer known by its key alone presents: signed by no
// authority, for no use and bearing no name, and ending at expires.
func bare(expires time.Time) *x509.Certificate {
	return &x509.Certificate{
		Subject:   pkix.Name{CommonName: "a peer known by its key"},
		NotBefore: time.Now().Add(-48 * time.Hour),
		NotAfter:  expires,
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}
}

// alone makes such a certificate, around a key of its own.
func alone(t *testing.T, expires time.Time) *tls.Certificate {
	t.Helper()

	return made(t, bare(expires), nil)
}

// spelling is the extension that holds a certificate's names, with one URI
// written as it is given: x509 writes a URI only as net/url reads it back.
func spelling(t *testing.T, written string) pkix.Extension {
	t.Helper()

	names, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(written)}})
	if err != nil {
		t.Fatal(err)
	}

	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: names}
}

// always is an Identity that has one certificate.
func always(certificate *tls.Certificate) func() (*tls.Certificate, error) {
	return func() (*tls.Certificate, error) { return certificate, nil }
}

// under is the authority of one pool that does not change.
func under(roots *x509.CertPool, accepts func(*url.URL) error) xhttp.Authority {
	return xhttp.NewAuthority(func() *x509.CertPool { return roots }, accepts)
}

// onlyWeb accepts the clients of these tests, and no other.
func onlyWeb(identity *url.URL) error {
	if identity.String() != web {
		return errNotWeb
	}

	return nil
}

// anyone accepts every peer the authority vouches for.
func anyone(*url.URL) error { return nil }

// holding accepts the client that holds key, and no other.
func holding(key crypto.PublicKey) func(crypto.PublicKey) error {
	return func(presented crypto.PublicKey) error {
		if same, compared := key.(interface {
			Equal(other crypto.PublicKey) bool
		}); !compared || !same.Equal(presented) {
			return errStranger
		}

		return nil
	}
}

// written is what a server wrote to its ErrorLog.
type written struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (w *written) Write(line []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.text.Write(line)
}

func (w *written) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.text.String()
}

// careful is a listener whose connections the server closes as a careful
// one does: for writing first, and for good once the client has closed its
// side. A server that hangs up with what it was sent still unread resets
// the connection, and the last thing it said, an alert, may be lost with
// it: what a client is told of a refusal is tested on one that arrives.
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

// serving is an http.Server on a listener of this package.
type serving struct {
	// address is the server's host and port, and url its address over https.
	address, url string
	log          *written

	// connections is how many the server accepted, gone how many of them
	// have ended, and requests how many it heard.
	connections, gone, requests atomic.Int32
}

// serve starts an http.Server on a listener under config. It answers each
// request with the serial number of the client's certificate, unless it is
// given a handler, and gives a handshake ten seconds, unless tune says
// otherwise.
func serve(t *testing.T, config listen.Config, handler http.HandlerFunc, tune func(*http.Server)) *serving {
	t.Helper()

	inner, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	started := &serving{address: inner.Addr().String(), log: &written{}}
	started.url = "https://" + started.address

	if handler == nil {
		handler = func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].SerialNumber.String())
		}
	}

	hosted := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started.requests.Add(1)

			handler(w, r)
		}),
		ErrorLog:          slog.NewLogLogger(slog.NewTextHandler(started.log, nil), slog.LevelError),
		ReadHeaderTimeout: 10 * time.Second,
		ConnState: func(_ net.Conn, state http.ConnState) {
			switch state { //nolint:exhaustive // the two that are counted
			case http.StateNew:
				started.connections.Add(1)
			case http.StateClosed:
				started.gone.Add(1)
			}
		},
	}

	if tune != nil {
		tune(hosted)
	}

	done := make(chan error, 1)

	go func() { done <- hosted.Serve(listen.New(careful{inner}, config)) }()

	t.Cleanup(func() {
		_ = hosted.Close()

		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("the server ended with %v", err)
		}
	})

	return started
}

// plain is a client of net/http's own, which presents certificate when it
// has one, verifies nothing of the server, speaks HTTP/1.1, and does what
// configure adds. It ends none of its connections by itself.
func plain(t *testing.T, certificate *tls.Certificate, configure func(*tls.Config)) *http.Client {
	t.Helper()

	config := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}

	if certificate != nil {
		config.Certificates = []tls.Certificate{*certificate}
	}

	if configure != nil {
		configure(config)
	}

	transport := &http.Transport{TLSClientConfig: config}

	t.Cleanup(transport.CloseIdleConnections)

	return &http.Client{Transport: transport}
}

// answer is a response read to its end.
type answer struct {
	status, major int
	body          string
	state         *tls.ConnectionState
}

// ask makes one request and reads its response.
func ask(t *testing.T, through *http.Client, address string) (answer, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := through.Do(req)
	if err != nil {
		return answer{}, err
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)

	return answer{status: resp.StatusCode, major: resp.ProtoMajor, body: string(body), state: resp.TLS}, err
}

// post sends a request with a body, which net/http does not make again on
// another connection when the first fails, and reads its response.
func post(t *testing.T, through *http.Client, address string) error {
	t.Helper()

	// An exchange nothing ends is ended here, and fails its test: not the
	// whole run, at its limit.
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader("content"))
	if err != nil {
		t.Fatal(err)
	}

	resp, err := through.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			t.Errorf("a request to %s was not ended within twenty seconds", address)
		}

		return err
	}

	defer func() { _ = resp.Body.Close() }()

	_, err = io.ReadAll(resp.Body)

	return err
}

// served checks that got is the answer of a server that saw certificate.
func served(t *testing.T, what string, got answer, err error, certificate *tls.Certificate) {
	t.Helper()

	if err != nil || got.status != http.StatusOK || got.body != certificate.Leaf.SerialNumber.String() {
		t.Errorf(
			"%s: %d %q, %v; want 200 and the serial number of the client's certificate",
			what,
			got.status,
			got.body,
			err,
		)
	}
}

// told dials address under TLS as a client that presents certificate, when
// it has one, and returns what the server said of it: the alert that ended
// the connection, or "" when none did before the server closed it.
func told(t *testing.T, address string, certificate *tls.Certificate) string {
	t.Helper()

	config := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}

	if certificate != nil {
		config.Certificates = []tls.Certificate{*certificate}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	conn, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", address)
	if err == nil {
		defer func() { _ = conn.Close() }()

		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

		// With TLS 1.3 a client is done with the handshake before the
		// server has read its certificate: what the server makes of it
		// comes with the first read.
		_, err = conn.Read(make([]byte, 1))
	}

	if alert, found := errors.AsType[*net.OpError](err); found && alert.Op == "remote error" {
		return alert.Err.Error()
	}

	t.Errorf("a client that was to be refused: %v, want an alert of the server's", err)

	return ""
}

// until waits for reached to hold, and fails the test when it does not
// within ten seconds.
func until(t *testing.T, what string, reached func() bool) {
	t.Helper()

	for deadline := time.Now().Add(10 * time.Second); !reached(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within ten seconds", what)
		}
	}
}

// TestNewWrapsAListener: the listener's address, its closing and its errors
// are those of the one it wraps, and what it returns is a *tls.Conn it has
// made no handshake on: a client that says nothing holds no other up.
func TestNewWrapsAListener(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)

	inner, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	listener := listen.New(inner, listen.Config{
		Identity:  always(server(t, authority, tomorrow())),
		Authority: under(roots, onlyWeb),
	})

	if listener.Addr().String() != inner.Addr().String() {
		t.Errorf("the listener is at %v, and the one it wraps at %v", listener.Addr(), inner.Addr())
	}

	// Two clients that say nothing.
	for range 2 {
		silent, failed := (&net.Dialer{}).DialContext(t.Context(), "tcp", inner.Addr().String())
		if failed != nil {
			t.Fatal(failed)
		}

		t.Cleanup(func() { _ = silent.Close() })

		accepted := make(chan net.Conn, 1)

		go func() {
			conn, _ := listener.Accept()
			accepted <- conn
		}()

		select {
		case conn := <-accepted:
			if _, secured := conn.(*tls.Conn); !secured {
				t.Fatalf("Accept returned a %T, want a *tls.Conn", conn)
			}

			t.Cleanup(func() { _ = conn.Close() })
		case <-time.After(10 * time.Second):
			t.Fatal("Accept waits for a client that says nothing")
		}
	}

	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err = listener.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept on a listener that was closed: %v, want the error of the listener it wraps", err)
	}

	if _, err = inner.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the listener it wraps, once it was closed: %v, want it closed too", err)
	}
}

// TestWhatAConfigCannotSay: New panics on no listener, no Identity, neither
// an Authority nor Keys, both, and a level there is none of.
func TestWhatAConfigCannotSay(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)
	identity := always(server(t, authority, tomorrow()))
	known := under(roots, onlyWeb)
	keys := holding(alone(t, tomorrow()).Leaf.PublicKey)

	inner, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = inner.Close() })

	panics := func(inner net.Listener, config listen.Config) (panicked bool) {
		defer func() { panicked = recover() != nil }()

		listen.New(inner, config)

		return false
	}

	for name, refused := range map[string]struct {
		inner  net.Listener
		config listen.Config
	}{
		"no listener":                   {nil, listen.Config{Identity: identity, Authority: known}},
		"no Identity":                   {inner, listen.Config{Authority: known}},
		"no Identity, with Keys":        {inner, listen.Config{Keys: keys}},
		"neither an Authority nor Keys": {inner, listen.Config{Identity: identity}},
		"an Authority and Keys":         {inner, listen.Config{Identity: identity, Authority: known, Keys: keys}},
		"a level there is none of":      {inner, listen.Config{Identity: identity, Authority: known, MinTLS: xhttp.Obsolete + 1}},
		"Obsolete, with an Authority":   {inner, listen.Config{Identity: identity, Authority: known, MinTLS: xhttp.Obsolete}},
		"Obsolete, with Keys":           {inner, listen.Config{Identity: identity, Keys: keys, MinTLS: xhttp.Obsolete}},
		"a level below the first":       {inner, listen.Config{Identity: identity, Keys: keys, MinTLS: -1}},
		"a key level there is none of": {
			inner, listen.Config{Identity: identity, Authority: known, MinKeys: xhttp.AnyKeys + 1},
		},
		"a key level below the first": {inner, listen.Config{Identity: identity, Keys: keys, MinKeys: -1}},
	} {
		if !panics(refused.inner, refused.config) {
			t.Errorf("%s: New did not panic", name)
		}
	}

	for name, taken := range map[string]listen.Config{
		"an Authority":                 {Identity: identity, Authority: known},
		"Keys":                         {Identity: identity, Keys: keys},
		"an Authority at AnyClassical": {Identity: identity, Authority: known, MinTLS: xhttp.AnyClassical},
		"Keys at StrongClassical":      {Identity: identity, Keys: keys, MinTLS: xhttp.StrongClassical},
		"an Authority at StrongKeys":   {Identity: identity, Authority: known, MinKeys: xhttp.StrongKeys},
		"Keys at AnyKeys":              {Identity: identity, Keys: keys, MinKeys: xhttp.AnyKeys},
	} {
		if panics(inner, taken) {
			t.Errorf("%s: New panicked", name)
		}
	}
}

// TestAClientOfTheAuthorityIsServed: over HTTP/2 by a transport of this
// module, which has the same Authority and an Identity, and over HTTP/1.1
// by a client of net/http's own; whether or not the client names a server.
// A handler reads the client's URI from the request, and no chain that
// crypto/tls verified. The authority's function is handed a copy.
func TestAClientOfTheAuthorityIsServed(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)
	front, own := client(t, authority, nil), server(t, authority, tomorrow())

	var asked atomic.Int32

	// One authority for both sides: it knows the server and its clients.
	both := under(roots, func(identity *url.URL) error {
		if identity.String() != web && identity.String() != billing {
			return errNotWeb
		}

		asked.Add(1)

		// Its own to keep, and to write to.
		identity.Path = "/another"

		return nil
	})

	started := serve(
		t,
		listen.Config{Identity: always(own), Authority: both},
		func(w http.ResponseWriter, r *http.Request) {
			presented := r.TLS.PeerCertificates[0]

			if len(presented.URIs) != 1 || presented.URIs[0].String() != web {
				t.Errorf("a handler reads the client's URIs as %v, want %s", presented.URIs, web)
			}

			if len(r.TLS.VerifiedChains) != 0 {
				t.Errorf("a handler reads %d chains crypto/tls verified, want none", len(r.TLS.VerifiedChains))
			}

			_, _ = io.WriteString(w, presented.SerialNumber.String())
		},
		nil,
	)

	got, err := ask(t, xhttp.NewClient(xhttp.Config{Authority: both, Identity: always(front)}), started.url)
	served(t, "a transport of this module", got, err, front)

	if got.major != 2 {
		t.Errorf("a transport of this module was answered over HTTP/%d, want HTTP/2", got.major)
	}

	if err == nil && got.state.PeerCertificates[0].SerialNumber.Cmp(own.Leaf.SerialNumber) != 0 {
		t.Error("the transport saw another certificate than the listener's Identity")
	}

	// The server's URI by the transport, and the client's by the listener.
	if asked.Load() != 2 {
		t.Errorf("the authority's function was asked %d times for one connection, want 2", asked.Load())
	}

	got, err = ask(t, plain(t, front, nil), started.url)
	served(t, "a client of net/http's", got, err, front)

	if got.major != 1 {
		t.Errorf("a client that offers HTTP/1.1 alone was answered over HTTP/%d", got.major)
	}

	named := plain(t, front, func(config *tls.Config) { config.ServerName = "billing.example.org" })

	got, err = ask(t, named, started.url)
	served(t, "a client that names a server", got, err, front)

	if err == nil && got.state.PeerCertificates[0].SerialNumber.Cmp(own.Leaf.SerialNumber) != 0 {
		t.Error("a client that names a server saw another certificate than the listener's Identity")
	}

	if lines := started.log.String(); lines != "" {
		t.Errorf("the server wrote to its ErrorLog: %s", lines)
	}
}

// TestWhatAnAuthorityDoesNotVouchFor: a client of another authority, one
// whose certificate has ended, is for authenticating a server, bears no
// URI, two, one that does not read back as written or one the program
// refuses, and one that presents none: each is sent an alert, hears nothing
// of a handler, and has the reason in the ErrorLog. The program's function
// is asked about none but the last kind.
func TestWhatAnAuthorityDoesNotVouchFor(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)
	stranger, _ := root(t)

	var asked atomic.Int32

	started := serve(t, listen.Config{
		Identity: always(server(t, authority, tomorrow())),
		Authority: under(roots, func(identity *url.URL) error {
			asked.Add(1)

			return onlyWeb(identity)
		}),
	}, nil, nil)

	const bad, required = "tls: bad certificate", "tls: certificate required"

	for _, refused := range []struct {
		name        string
		certificate *tls.Certificate
		alert       string
		// logged is in what the server wrote of it, and asks how many times
		// the program's function was asked about it.
		logged string
		asks   int32
	}{
		{"no certificate", nil, required, "client didn't provide a certificate", 0},
		{"a certificate of another authority", client(t, stranger, nil), bad, "signed by unknown authority", 0},
		{"a certificate that has ended", client(t, authority, func(template *x509.Certificate) {
			template.NotAfter = yesterday()
		}), bad, "is after", 0},
		{"a certificate that has not begun", client(t, authority, func(template *x509.Certificate) {
			template.NotBefore = tomorrow().Add(-time.Hour)
		}), bad, "is before", 0},
		{"a certificate for authenticating a server", client(t, authority, func(template *x509.Certificate) {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}), bad, "incompatible key usage", 0},
		{"a certificate that bears no URI", client(t, authority, func(template *x509.Certificate) {
			template.URIs = nil
		}), bad, "the client's certificate bears 0 URIs", 0},
		{"a certificate that bears two URIs", client(t, authority, func(template *x509.Certificate) {
			template.URIs = named(t, web, billing)
		}), bad, "the client's certificate bears 2 URIs", 0},
		{"a URI that does not read back as written", client(t, authority, func(template *x509.Certificate) {
			template.URIs = nil
			template.ExtraExtensions = []pkix.Extension{spelling(t, "SPIFFE"+web[len("spiffe"):])}
		}), bad, "does not read back as it is written", 0},
		{"a URI the program refuses", client(t, authority, func(template *x509.Certificate) {
			template.URIs = named(t, billing)
		}), bad, billing + ": " + errNotWeb.Error(), 1},
	} {
		before, lines := asked.Load(), len(started.log.String())

		if alert := told(t, started.address, refused.certificate); alert != refused.alert {
			t.Errorf("%s: the client was told %q, want %q", refused.name, alert, refused.alert)
		}

		// The server writes what it made of a handshake once it has ended.
		until(t, refused.name+", in the ErrorLog", func() bool {
			return strings.Contains(started.log.String()[lines:], refused.logged)
		})

		if line := started.log.String()[lines:]; !strings.Contains(line, "TLS handshake error") ||
			(refused.certificate != nil && !strings.Contains(line, "not a client of the authority")) {
			t.Errorf("%s: the server wrote %q, want a handshake that the listener refused", refused.name, line)
		}

		if asks := asked.Load() - before; asks != refused.asks {
			t.Errorf("%s: the program's function was asked %d times, want %d", refused.name, asks, refused.asks)
		}
	}

	// A transport of this module is told the same way, and says so when
	// the alert is what it is left with: over HTTP/2, net/http keeps
	// nothing of one that comes before the first request is on its way.
	_, err := ask(t, xhttp.NewClient(xhttp.Config{
		Authority: under(roots, anyone), Identity: always(client(t, stranger, nil)),
	}), started.url)

	if alert, found := errors.AsType[*net.OpError](err); found && alert.Op == "remote error" {
		if !errors.Is(err, xhttp.ErrIdentityRefused) {
			t.Errorf("a transport of this module, refused with an alert: %v, want ErrIdentityRefused", err)
		}
	} else if err == nil || errors.Is(err, xhttp.ErrAuthorityMismatch) {
		t.Errorf("a transport of this module whose client is refused: %v, want a refusal of the server's", err)
	}

	if heard := started.requests.Load(); heard != 0 {
		t.Errorf("the server heard %d requests of clients it refused", heard)
	}

	// And the client it knows is served, by the same listener.
	front := client(t, authority, nil)

	got, err := ask(t, plain(t, front, nil), started.url)
	served(t, "a client of the authority, after those", got, err, front)
}

// TestTheRootsAreAskedAtEveryHandshake: the roots that were replaced are
// the ones the next client is held to, and no pool vouches for no client.
func TestTheRootsAreAskedAtEveryHandshake(t *testing.T) {
	t.Parallel()

	first, firstRoots := root(t)
	second, secondRoots := root(t)

	var current atomic.Pointer[x509.CertPool]

	current.Store(firstRoots)

	started := serve(t, listen.Config{
		Identity:  always(server(t, first, tomorrow())),
		Authority: xhttp.NewAuthority(current.Load, onlyWeb),
	}, nil, nil)

	ofFirst, ofSecond := client(t, first, nil), client(t, second, nil)

	got, err := ask(t, plain(t, ofFirst, nil), started.url)
	served(t, "a client of the first roots", got, err, ofFirst)

	if alert := told(t, started.address, ofSecond); alert != "tls: bad certificate" {
		t.Errorf("a client of roots the authority does not have yet was told %q", alert)
	}

	current.Store(secondRoots)

	got, err = ask(t, plain(t, ofSecond, nil), started.url)
	served(t, "a client of the roots that replaced the first", got, err, ofSecond)

	if alert := told(t, started.address, ofFirst); alert != "tls: bad certificate" {
		t.Errorf("a client of the roots that were replaced was told %q", alert)
	}

	current.Store(nil)

	if alert := told(t, started.address, ofSecond); alert != "tls: bad certificate" {
		t.Errorf("a client of an authority that has no pool was told %q", alert)
	}

	until(t, "no pool, in the ErrorLog", func() bool {
		return strings.Contains(started.log.String(), "the authority has no roots")
	})
}

// TestAClientUnderAnIntermediate: the chain is made through what the client
// presents with its certificate, and not without it.
func TestAClientUnderAnIntermediate(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)

	between := made(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "an authority under the authority"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              tomorrow(),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, authority)

	started := serve(t, listen.Config{
		Identity:  always(server(t, authority, tomorrow())),
		Authority: under(roots, onlyWeb),
	}, nil, nil)

	front := client(t, between, nil)

	if len(front.Certificate) != 2 {
		t.Fatalf("a client under an intermediate presents %d certificates, want its own and the intermediate's",
			len(front.Certificate))
	}

	got, err := ask(t, plain(t, front, nil), started.url)
	served(t, "a client that presents its intermediate", got, err, front)

	bare := &tls.Certificate{Certificate: front.Certificate[:1], PrivateKey: front.PrivateKey, Leaf: front.Leaf}

	if alert := told(t, started.address, bare); alert != "tls: bad certificate" {
		t.Errorf("a client that presents no intermediate was told %q", alert)
	}
}

// TestTheIdentityIsAskedAtEveryHandshake: once for a connection, whatever
// it carries, and again for the next: a certificate that was renewed is the
// one the next client sees. One that fails, and one that gives nothing,
// fail the handshake and are in the ErrorLog; the listener serves again
// once there is a certificate.
func TestTheIdentityIsAskedAtEveryHandshake(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)
	front := client(t, authority, nil)

	var (
		calls   atomic.Int32
		current atomic.Pointer[tls.Certificate]
		failing atomic.Pointer[error]
	)

	first, renewed := server(t, authority, tomorrow()), server(t, authority, tomorrow())
	current.Store(first)

	started := serve(t, listen.Config{
		Identity: func() (*tls.Certificate, error) {
			calls.Add(1)

			if err := failing.Load(); err != nil {
				return nil, *err
			}

			return current.Load(), nil
		},
		Authority: under(roots, onlyWeb),
	}, nil, nil)

	kept := plain(t, front, nil)

	for range 3 {
		got, err := ask(t, kept, started.url)
		served(t, "a client on one connection", got, err, front)

		if err == nil && got.state.PeerCertificates[0].SerialNumber.Cmp(first.Leaf.SerialNumber) != 0 {
			t.Error("the client saw another certificate than the first")
		}
	}

	if calls.Load() != 1 || started.connections.Load() != 1 {
		t.Errorf("three requests asked the Identity %d times on %d connections, want once on one",
			calls.Load(), started.connections.Load())
	}

	current.Store(renewed)

	got, err := ask(t, plain(t, front, nil), started.url)
	served(t, "a client on a new connection", got, err, front)

	if err == nil && got.state.PeerCertificates[0].SerialNumber.Cmp(renewed.Leaf.SerialNumber) != 0 {
		t.Error("a new connection saw another certificate than the renewed one")
	}

	if calls.Load() != 2 {
		t.Errorf("a second connection asked the Identity %d times in all, want 2", calls.Load())
	}

	for name, fails := range map[string]func(){
		"an Identity that fails":                 func() { failing.Store(&errNoKey) },
		"an Identity that gives nothing":         func() { current.Store(nil) },
		"an Identity that gives no certificate":  func() { current.Store(&tls.Certificate{}) },
		"an Identity that gives what is not one": func() { current.Store(&tls.Certificate{Certificate: [][]byte{{1, 2, 3}}}) },
	} {
		failing.Store(nil)
		fails()

		lines := len(started.log.String())

		if alert := told(t, started.address, front); alert != "tls: internal error" {
			t.Errorf("%s: the client was told %q, want an error of the server's own", name, alert)
		}

		until(t, name+", in the ErrorLog", func() bool {
			return strings.Contains(started.log.String()[lines:], "no certificate to present")
		})
	}

	if lines := started.log.String(); !strings.Contains(lines, errNoKey.Error()) {
		t.Errorf("the ErrorLog has no word of the Identity's own error: %s", lines)
	}

	failing.Store(nil)
	current.Store(renewed)

	got, err = ask(t, plain(t, front, nil), started.url)
	served(t, "a client, once there is a certificate again", got, err, front)
}

// TestAConnectionEndsWithTheFirstOfItsTwoCertificates: under an Authority a
// connection that is kept is closed when the client's certificate ends, or
// the listener's own, whichever comes first and no sooner; an exchange
// that is under way then ends with it, its handler told so by the
// request's context; and the next connection asks for the certificates
// there are by then. The listener's own is the one it presents, the first of
// its chain, whatever certificate its Leaf is.
func TestAConnectionEndsWithTheFirstOfItsTwoCertificates(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)

	for name, ends := range map[string]struct {
		clients, servers func() time.Time
		// read is when the certificate that is the listener's Leaf ends,
		// when that is another than the one it presents.
		read func() time.Time
	}{
		"the client's certificate": {clients: soon, servers: tomorrow},
		"the listener's own":       {clients: tomorrow, servers: soon},
		"the listener's own, with the Leaf of another that ends later": {
			clients: tomorrow, servers: soon, read: tomorrow,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var (
				current  atomic.Pointer[tls.Certificate]
				told     atomic.Bool
				released = make(chan struct{})
			)

			t.Cleanup(func() { close(released) })

			presented := server(t, authority, ends.servers())
			current.Store(presented)

			if ends.read != nil {
				current.Store(&tls.Certificate{
					Certificate: presented.Certificate,
					PrivateKey:  presented.PrivateKey,
					Leaf:        server(t, authority, ends.read()).Leaf,
				})
			}

			started := serve(t, listen.Config{
				Identity:  func() (*tls.Certificate, error) { return current.Load(), nil },
				Authority: under(roots, onlyWeb),
			}, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/held" {
					// A server reads from a connection once it has the
					// whole of a request.
					_, _ = io.Copy(io.Discard, r.Body)

					select {
					case <-released:
					case <-r.Context().Done():
						told.Store(true)
					}

					return
				}

				_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].SerialNumber.String())
			}, nil)

			front := client(t, authority, func(template *x509.Certificate) { template.NotAfter = ends.clients() })
			kept := plain(t, front, nil)

			got, err := ask(t, kept, started.url)
			served(t, "a client whose connection has not ended", got, err, front)

			// The first of the two ends, as the certificates say them: to
			// the second.
			end := front.Leaf.NotAfter
			if servers := presented.Leaf.NotAfter; servers.Before(end) {
				end = servers
			}

			// An exchange that is under way when the connection ends, and
			// one net/http does not make again on another connection.
			if err = post(t, kept, started.url+"/held"); err == nil {
				t.Error("an exchange under way when the certificate ended was answered")
			}

			if early := time.Until(end); early > 50*time.Millisecond {
				t.Errorf("the connection ended %v before the certificate did", early)
			}

			until(t, "the connection, closed by the server", func() bool { return started.gone.Load() == 1 })

			if late := time.Since(end); late > 8*time.Second {
				t.Errorf("the connection ended %v after the certificate did", late)
			}

			if !told.Load() {
				t.Error("the handler of the exchange under way was not told by the request's context")
			}

			// The certificates there are by then.
			current.Store(server(t, authority, tomorrow()))

			renewed := client(t, authority, nil)

			got, err = ask(t, plain(t, renewed, nil), started.url)
			served(t, "a client with a certificate that was renewed", got, err, renewed)

			if started.connections.Load() != 2 {
				t.Errorf(
					"the server took %d connections, want the one that ended and one more",
					started.connections.Load(),
				)
			}
		})
	}
}

// TestAnExchangeOverHTTP2EndsWithTheCertificate: over HTTP/2, an exchange
// that is under way when the client's certificate ends fails for the
// client, its handler is told by the request's context, and the server
// closes the connection, no sooner than the certificate ends.
func TestAnExchangeOverHTTP2EndsWithTheCertificate(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)

	var (
		told     atomic.Bool
		released = make(chan struct{})
	)

	t.Cleanup(func() { close(released) })

	started := serve(t, listen.Config{
		Identity:  always(server(t, authority, tomorrow())),
		Authority: under(roots, onlyWeb),
	}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/held" {
			_, _ = io.Copy(io.Discard, r.Body)

			select {
			case <-released:
			case <-r.Context().Done():
				told.Store(true)
			}

			return
		}

		_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].SerialNumber.String())
	}, nil)

	front := client(t, authority, func(template *x509.Certificate) { template.NotAfter = soon() })

	// A client of net/http's own that speaks HTTP/2, which plain does not.
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{*front},
		},
		ForceAttemptHTTP2: true,
	}

	t.Cleanup(transport.CloseIdleConnections)

	kept := &http.Client{Transport: transport}

	got, err := ask(t, kept, started.url)
	served(t, "a client whose connection has not ended", got, err, front)

	if got.major != 2 {
		t.Fatalf("the client was answered over HTTP/%d, want HTTP/2", got.major)
	}

	end := front.Leaf.NotAfter

	if err = post(t, kept, started.url+"/held"); err == nil {
		t.Error("an exchange under way when the certificate ended was answered")
	}

	if early := time.Until(end); early > 50*time.Millisecond {
		t.Errorf("the exchange ended %v before the certificate did", early)
	}

	until(t, "the connection, closed by the server", func() bool { return started.gone.Load() == 1 })

	if late := time.Since(end); late > 8*time.Second {
		t.Errorf("the connection ended %v after the certificate did", late)
	}

	until(t, "the handler, told by the request's context", told.Load)

	if made := started.connections.Load(); made != 1 {
		t.Errorf("the server took %d connections, want the one that ended", made)
	}
}

// TestNothingIsWrittenPastTheEnd: a server that is neither reading from a
// connection nor writing to it when its certificates end, with a request
// whose body its handler has not read, finds out when it next does either:
// what the handler writes then is not sent, and fails with ErrExpired.
func TestNothingIsWrittenPastTheEnd(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)
	front := client(t, authority, func(template *x509.Certificate) { template.NotAfter = soon() })

	wrote := make(chan error, 1)

	started := serve(t, listen.Config{
		Identity:  always(server(t, authority, tomorrow())),
		Authority: under(roots, onlyWeb),
	}, func(w http.ResponseWriter, r *http.Request) {
		// Past the end, and by more than the clock of a deadline may differ
		// from this one.
		time.Sleep(time.Until(r.TLS.PeerCertificates[0].NotAfter) + 500*time.Millisecond)

		_, _ = io.WriteString(w, "content")

		wrote <- http.NewResponseController(w).Flush()
	}, nil)

	if err := post(t, plain(t, front, nil), started.url); err == nil {
		t.Error("a response written past the certificate's end was received")
	}

	select {
	case err := <-wrote:
		if !errors.Is(err, xhttp.ErrExpired) {
			t.Errorf("the handler's write past the end: %v, want ErrExpired", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the handler did not write")
	}

	until(t, "the connection, closed by the server", func() bool { return started.gone.Load() == 1 })
}

// TestTheTimeAHandshakeIsGivenIsTheLeastOfTheServers: a client that says
// nothing is let go when the least of the server's ReadHeaderTimeout,
// ReadTimeout and WriteTimeout is up, whichever of the three that is, and
// is not let go by a server that sets none.
func TestTheTimeAHandshakeIsGivenIsTheLeastOfTheServers(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)
	own := server(t, authority, tomorrow())

	// least is the time a handshake is to be given, and more a time no test
	// waits for.
	const least, more = 300 * time.Millisecond, time.Minute

	for name, row := range map[string]struct {
		header, read, write time.Duration
		limited             bool
	}{
		"ReadHeaderTimeout the least": {least, more, more, true},
		"ReadTimeout the least":       {more, least, more, true},
		"WriteTimeout the least":      {more, more, least, true},
		"WriteTimeout alone":          {0, 0, least, true},
		"none":                        {0, 0, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			started := serve(
				t,
				listen.Config{Identity: always(own), Authority: under(roots, onlyWeb)},
				nil,
				func(hosted *http.Server) {
					hosted.ReadHeaderTimeout, hosted.ReadTimeout, hosted.WriteTimeout = row.header, row.read, row.write
				},
			)

			silent, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", started.address)
			if err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() { _ = silent.Close() })

			began := time.Now()

			// How long the client waits to be let go: well past the least
			// and well short of more; and, of a server that is to give no
			// limit, a few times the least.
			patience := 4 * least
			if row.limited {
				patience = 10 * time.Second
			}

			_ = silent.SetReadDeadline(began.Add(patience))

			_, err = silent.Read(make([]byte, 1))
			waited, kept := time.Since(began), errors.Is(err, os.ErrDeadlineExceeded)

			switch {
			case row.limited && (kept || waited < least/2):
				t.Errorf("the server let a silent client go after %v (%v), want after %v", waited, err, least)
			case !row.limited && !kept:
				t.Errorf("a server with no timeout let a silent client go after %v: %v", waited, err)
			}
		})
	}
}

// TestTheTimeAHandshakeIsGivenStillEndsIt: the server gives a handshake so
// long, and the listener learns the end of its certificate in the middle of
// it: a client that stops there is let go when the server's time is up, and
// not when the certificate ends.
func TestTheTimeAHandshakeIsGivenStillEndsIt(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)

	started := serve(t, listen.Config{
		Identity:  always(server(t, authority, tomorrow())),
		Authority: under(roots, onlyWeb),
	}, nil, func(hosted *http.Server) { hosted.ReadHeaderTimeout = time.Second })

	stopped, release := make(chan struct{}), make(chan struct{})

	t.Cleanup(func() { close(release) })

	// A client that has the server's certificate, and never presents its
	// own.
	config := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			close(stopped)
			<-release

			return nil, errNoKey
		},
	}

	raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", started.address)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = raw.Close() })

	go func() { _ = tls.Client(raw, config).HandshakeContext(t.Context()) }()

	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the client was not asked for its certificate")
	}

	began := time.Now()

	until(t, "a handshake the client stopped in the middle of", func() bool { return started.gone.Load() == 1 })

	if took := time.Since(began); took > 8*time.Second {
		t.Errorf("the server let the client go after %v, and gives a handshake one second", took)
	}

	until(t, "the handshake, in the ErrorLog", func() bool {
		return strings.Contains(started.log.String(), "TLS handshake error")
	})

	if lines := started.log.String(); !strings.Contains(lines, "timeout") || strings.Contains(lines, "expired") {
		t.Errorf("the server wrote %q, want a handshake that ran out of time", lines)
	}
}

// TestAClientKnownByItsKey: under Keys a client is served when the function
// returns nil for the key of its certificate, which no one signed, is for
// no use and has ended, and so has the listener's own: no date is
// consulted, and the connection is kept. The function is asked at every
// handshake, so a key the program comes to know is served with no new
// listener; a key it does not know is refused with the function's error in
// the ErrorLog, and a client with no certificate before it is asked.
func TestAClientKnownByItsKey(t *testing.T) {
	t.Parallel()

	known, later, stranger := alone(t, yesterday()), alone(t, yesterday()), alone(t, tomorrow())

	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// A client whose key is of another kind.
	other := around(t, edwards, bare(yesterday()), nil)

	var (
		asked atomic.Int32
		taken sync.Map
	)

	taken.Store(known, true)
	taken.Store(other, true)

	started := serve(t, listen.Config{
		Identity: always(alone(t, yesterday())),
		// For the client whose key is of another kind.
		MinKeys: xhttp.AnyKeys,
		Keys: func(key crypto.PublicKey) error {
			asked.Add(1)

			var found bool

			taken.Range(func(certificate, _ any) bool {
				found = holding(certificate.(*tls.Certificate).Leaf.PublicKey)(key) == nil

				return !found
			})

			if !found {
				return errStranger
			}

			return nil
		},
	}, nil, nil)

	kept := plain(t, known, nil)

	for range 2 {
		got, failed := ask(t, kept, started.url)
		served(t, "a client whose key the program knows", got, failed, known)
	}

	if asked.Load() != 1 || started.connections.Load() != 1 {
		t.Errorf(
			"two requests asked of the key %d times on %d connections, want once on one, kept though both certificates have ended",
			asked.Load(),
			started.connections.Load(),
		)
	}

	got, err := ask(t, plain(t, other, nil), started.url)
	served(t, "a client whose key is an Ed25519 one", got, err, other)

	// Signed by a key the program knows, whose own certificate comes
	// behind it.
	signed := made(t, bare(tomorrow()), known)
	signed.Certificate = append(signed.Certificate, known.Certificate...)

	for name, refused := range map[string]*tls.Certificate{
		"a key the program does not know":        stranger,
		"a key the program does not know yet":    later,
		"a certificate signed by a key it knows": signed,
	} {
		before, lines := asked.Load(), len(started.log.String())

		if alert := told(t, started.address, refused); alert != "tls: bad certificate" {
			t.Errorf("%s: the client was told %q", name, alert)
		}

		until(t, name+", in the ErrorLog", func() bool {
			return strings.Contains(started.log.String()[lines:], errStranger.Error())
		})

		if asked.Load()-before != 1 {
			t.Errorf("%s: the function was asked %d times, want once", name, asked.Load()-before)
		}
	}

	before := asked.Load()

	if alert := told(t, started.address, nil); alert != "tls: certificate required" {
		t.Errorf("a client with no certificate was told %q", alert)
	}

	if asked.Load() != before {
		t.Error("the function was asked about a client that presented no certificate")
	}

	if heard := started.requests.Load(); heard != 3 {
		t.Errorf("the server heard %d requests, want the 3 of the clients it knows", heard)
	}

	taken.Store(later, true)

	got, err = ask(t, plain(t, later, nil), started.url)
	served(t, "a client whose key the program came to know", got, err, later)
}

// TestACertificateWithoutItsKeyIsNotServed: a certificate is public. A
// client that presents one the listener would take, and holds another key,
// completes no handshake and hears nothing of a handler, under an Authority
// and under Keys, though the program's function said yes: it is asked
// before the client has shown that it holds the key.
func TestACertificateWithoutItsKeyIsNotServed(t *testing.T) {
	t.Parallel()

	authority, roots := root(t)
	front, known := client(t, authority, nil), alone(t, tomorrow())

	var asked atomic.Int32

	for name, held := range map[string]struct {
		config      listen.Config
		certificate *tls.Certificate
	}{
		"under an Authority": {listen.Config{
			Identity: always(server(t, authority, tomorrow())),
			Authority: under(roots, func(identity *url.URL) error {
				asked.Add(1)

				return onlyWeb(identity)
			}),
		}, front},
		"under Keys": {listen.Config{
			Identity: always(alone(t, tomorrow())),
			Keys: func(key crypto.PublicKey) error {
				asked.Add(1)

				return holding(known.Leaf.PublicKey)(key)
			},
		}, known},
	} {
		started := serve(t, held.config, nil, nil)

		asked.Store(0)

		// The certificate of one, and the key of another.
		keyless := &tls.Certificate{
			Certificate: held.certificate.Certificate,
			Leaf:        held.certificate.Leaf,
			PrivateKey:  alone(t, tomorrow()).PrivateKey,
		}

		if alert := told(t, started.address, keyless); alert == "" || alert == "tls: bad certificate" {
			t.Errorf(
				"%s, a certificate without its key: the client was told %q, want what a signature that is wrong is told",
				name,
				alert,
			)
		}

		if asked.Load() != 1 {
			t.Errorf(
				"%s: the program's function was asked %d times, want once, before the key was shown",
				name,
				asked.Load(),
			)
		}

		if heard := started.requests.Load(); heard != 0 {
			t.Errorf("%s: the server heard %d requests of a client without the key", name, heard)
		}

		got, err := ask(t, plain(t, held.certificate, nil), started.url)
		served(t, name+", the client that holds the key", got, err, held.certificate)
	}
}

// TestTheLevelIsATransports: each level takes the key exchanges it does for
// a transport, and those of the levels before it; TLS 1.2 is AnyClassical's alone.
func TestTheLevelIsATransports(t *testing.T) {
	t.Parallel()

	known := alone(t, tomorrow())

	only := func(exchange tls.CurveID) func(*tls.Config) {
		return func(config *tls.Config) {
			config.MinVersion, config.CurvePreferences = tls.VersionTLS13, []tls.CurveID{exchange}
		}
	}

	// What a client offers, and the first level that takes it.
	clients := map[string]struct {
		configure func(*tls.Config)
		from      xhttp.TLSLevel
	}{
		"P-384 with ML-KEM-1024": {only(tls.SecP384r1MLKEM1024), xhttp.StrongestPostQuantum},
		"X25519 with ML-KEM-768": {only(tls.X25519MLKEM768), xhttp.AnyPostQuantum},
		"P-256 with ML-KEM-768":  {only(tls.SecP256r1MLKEM768), xhttp.AnyPostQuantum},
		"P-384 alone":            {only(tls.CurveP384), xhttp.StrongClassical},
		"P-521 alone":            {only(tls.CurveP521), xhttp.StrongClassical},
		"X25519 alone":           {only(tls.X25519), xhttp.AnyClassical},
		"P-256 alone":            {only(tls.CurveP256), xhttp.AnyClassical},
		// Go has it, and takes it from nobody unless told to by name.
		"ML-KEM-1024 alone": {only(tls.MLKEM1024), xhttp.AnyClassical + 1},
		"TLS 1.2":           {func(config *tls.Config) { config.MaxVersion = tls.VersionTLS12 }, xhttp.AnyClassical},
	}

	for name, level := range map[string]xhttp.TLSLevel{
		"StrongestPostQuantum": xhttp.StrongestPostQuantum,
		"AnyPostQuantum":       xhttp.AnyPostQuantum,
		"StrongClassical":      xhttp.StrongClassical,
		"AnyClassical":         xhttp.AnyClassical,
	} {
		started := serve(t, listen.Config{
			MinTLS:   level,
			Identity: always(alone(t, tomorrow())),
			Keys:     holding(known.Leaf.PublicKey),
		}, nil, nil)

		for offered, client := range clients {
			got, err := ask(t, plain(t, known, client.configure), started.url)

			switch {
			case level >= client.from:
				served(t, name+", "+offered, got, err, known)
			case err == nil:
				t.Errorf("%s served a client that offers %s", name, offered)
			}
		}
	}
}

// TestAClientIsHeldToTheKeyLevel: under an Authority a client is served by
// the levels that take every key of its chain, the root's included, and
// under Keys by those that take its own, whatever it presents above it; a
// stricter level completes no handshake and says why in the ErrorLog. The
// keys are the last a client is held to: the program has been asked by
// then, and a client it refuses is refused for that.
func TestAClientIsHeldToTheKeyLevel(t *testing.T) {
	t.Parallel()

	const refusal = "a key the listener's level does not take"

	on := func(curve elliptic.Curve) crypto.Signer {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		return key
	}

	levels := []xhttp.KeyLevel{xhttp.StrongestKeys, xhttp.StrongKeys, xhttp.AnyKeys}

	for name, chain := range map[string]struct {
		root, client elliptic.Curve
		from         xhttp.KeyLevel
	}{
		"P-521":                        {elliptic.P521(), elliptic.P521(), xhttp.StrongestKeys},
		"a client on P-384":            {elliptic.P521(), elliptic.P384(), xhttp.StrongKeys},
		"an authority on P-384":        {elliptic.P384(), elliptic.P521(), xhttp.StrongKeys},
		"a client on P-256":            {elliptic.P521(), elliptic.P256(), xhttp.AnyKeys},
		"an authority on P-256":        {elliptic.P256(), elliptic.P521(), xhttp.AnyKeys},
		"P-256 under P-384, both ways": {elliptic.P384(), elliptic.P256(), xhttp.AnyKeys},
	} {
		authority := around(t, on(chain.root), &x509.Certificate{
			Subject:               pkix.Name{CommonName: "an authority"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              tomorrow(),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, nil)

		roots := x509.NewCertPool()
		roots.AddCert(authority.Leaf)

		known := around(t, on(chain.client), &x509.Certificate{
			Subject:     pkix.Name{CommonName: "a client"},
			NotBefore:   time.Now().Add(-time.Hour),
			NotAfter:    tomorrow(),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			URIs:        named(t, web),
		}, authority)

		for _, level := range levels {
			started := serve(t, listen.Config{
				Identity:  always(server(t, authority, tomorrow())),
				Authority: under(roots, onlyWeb),
				MinKeys:   level,
			}, nil, nil)

			got, err := ask(t, plain(t, known, nil), started.url)

			if level >= chain.from {
				served(t, name+", an Authority", got, err, known)

				continue
			}

			if err == nil || started.requests.Load() != 0 {
				t.Errorf("%s, an Authority at level %d: served, %v", name, level, err)
			}

			until(
				t,
				name+": the refusal is written",
				func() bool { return strings.Contains(started.log.String(), refusal) },
			)
		}
	}

	for name, client := range map[string]struct {
		curve elliptic.Curve
		from  xhttp.KeyLevel
	}{
		"a key on P-521": {elliptic.P521(), xhttp.StrongestKeys},
		"a key on P-384": {elliptic.P384(), xhttp.StrongKeys},
		"a key on P-256": {elliptic.P256(), xhttp.AnyKeys},
	} {
		known := around(t, on(client.curve), bare(tomorrow()), nil)

		for _, level := range levels {
			var asked atomic.Int32

			started := serve(t, listen.Config{
				Identity: always(alone(t, tomorrow())),
				MinKeys:  level,
				Keys: func(crypto.PublicKey) error {
					asked.Add(1)

					return nil
				},
			}, nil, nil)

			got, err := ask(t, plain(t, known, nil), started.url)

			if level >= client.from {
				served(t, name+", under Keys", got, err, known)

				if asked.Load() != 1 {
					t.Errorf("%s at level %d: the program was asked %d times, want once", name, level, asked.Load())
				}

				continue
			}

			if err == nil || started.requests.Load() != 0 || asked.Load() != 1 {
				t.Errorf(
					"%s at level %d: served, %v, and the program was asked %d times, want once",
					name,
					level,
					err,
					asked.Load(),
				)
			}

			until(
				t,
				name+": the refusal is written",
				func() bool { return strings.Contains(started.log.String(), refusal) },
			)
		}
	}

	lesser := func(name string, parent *tls.Certificate) *tls.Certificate {
		return around(t, on(elliptic.P256()), &x509.Certificate{
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              tomorrow(),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, parent)
	}

	// Its own key alone: what it presents above its certificate, on lesser
	// keys, is not what a client known by its key is known by.
	below := around(
		t,
		on(elliptic.P521()),
		bare(tomorrow()),
		lesser("between, on P-256", lesser("a root on P-256", nil)),
	)

	if presented := len(below.Certificate); presented != 2 {
		t.Fatalf("the client presents %d certificates, want its own and the one above it", presented)
	}

	started := serve(t, listen.Config{
		Identity: always(alone(t, tomorrow())),
		Keys:     holding(below.Leaf.PublicKey),
	}, nil, nil)

	got, err := ask(t, plain(t, below, nil), started.url)

	served(t, "a key on P-521 under keys on P-256, under Keys", got, err, below)

	// A client the program refuses is refused for that, whatever its key,
	// and so is one the authority's function refuses.
	stranger := around(t, on(elliptic.P256()), bare(tomorrow()), nil)

	started = serve(t, listen.Config{
		Identity: always(alone(t, tomorrow())),
		Keys:     holding(alone(t, tomorrow()).Leaf.PublicKey),
	}, nil, nil)

	if _, err = ask(t, plain(t, stranger, nil), started.url); err == nil {
		t.Error("a client the program does not know was served")
	}

	until(t, "the program's refusal is written", func() bool {
		return strings.Contains(started.log.String(), "not a client the program knows by its key")
	})

	if strings.Contains(started.log.String(), refusal) {
		t.Errorf("a client the program does not know was refused for its key:\n%s", started.log)
	}

	authority, roots := root(t)

	elsewhere := around(t, on(elliptic.P256()), &x509.Certificate{
		Subject:     pkix.Name{CommonName: "a client of another name"},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    tomorrow(),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        named(t, billing),
	}, authority)

	started = serve(t, listen.Config{
		Identity:  always(server(t, authority, tomorrow())),
		Authority: under(roots, onlyWeb),
	}, nil, nil)

	if _, err = ask(t, plain(t, elsewhere, nil), started.url); err == nil {
		t.Error("a client the authority's function refuses was served")
	}

	until(t, "the authority's refusal is written", func() bool {
		return strings.Contains(started.log.String(), "not a client of the authority")
	})

	if strings.Contains(started.log.String(), refusal) {
		t.Errorf("a client the authority's function refuses was refused for its key:\n%s", started.log)
	}
}

// remembering is a client's cache of sessions, which counts the tickets a server
// gave it.
type remembering struct {
	tls.ClientSessionCache

	tickets atomic.Int32
}

func (k *remembering) Put(key string, session *tls.ClientSessionState) {
	if session != nil {
		k.tickets.Add(1)
	}

	k.ClientSessionCache.Put(key, session)
}

// TestNoSessionIsResumed: a client that keeps its sessions is given no
// ticket for one, presents its certificate again, and is asked about again.
func TestNoSessionIsResumed(t *testing.T) {
	t.Parallel()

	known := alone(t, tomorrow())

	var asked, presented atomic.Int32

	own := alone(t, tomorrow())

	started := serve(t, listen.Config{
		Identity: func() (*tls.Certificate, error) {
			presented.Add(1)

			return own, nil
		},
		Keys: func(key crypto.PublicKey) error {
			asked.Add(1)

			return holding(known.Leaf.PublicKey)(key)
		},
	}, nil, nil)

	sessions := &remembering{ClientSessionCache: tls.NewLRUClientSessionCache(8)}

	for range 3 {
		// A client of its own each time, and so a connection of its own.
		got, err := ask(
			t,
			plain(t, known, func(config *tls.Config) { config.ClientSessionCache = sessions }),
			started.url,
		)
		served(t, "a client that keeps its sessions", got, err, known)

		if err == nil && got.state.DidResume {
			t.Error("the listener resumed a session")
		}
	}

	if asked.Load() != 3 || presented.Load() != 3 {
		t.Errorf("three connections: the keys were asked %d times and the Identity %d, want 3 and 3",
			asked.Load(), presented.Load())
	}

	if tickets := sessions.tickets.Load(); tickets != 0 {
		t.Errorf("the listener gave %d tickets for sessions it does not resume", tickets)
	}
}

// TestATransportThatKnowsItsServerByItsKey: the two sides that know each
// other by a key alone, a transport with a pin of the server's key and an
// Identity, and a listener with Keys, over HTTP/2; and a server of another
// key is not that transport's.
func TestATransportThatKnowsItsServerByItsKey(t *testing.T) {
	t.Parallel()

	front, own := alone(t, yesterday()), alone(t, yesterday())

	started := serve(t, listen.Config{Identity: always(own), Keys: holding(front.Leaf.PublicKey)}, nil, nil)

	pin, err := xhttp.NewKeyPin(started.address, own.Leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	got, err := ask(t, xhttp.NewClient(xhttp.Config{Pin: pin, Identity: always(front)}), started.url)
	served(t, "a transport with a pin of the server's key", got, err, front)

	if got.major != 2 {
		t.Errorf("it was answered over HTTP/%d, want HTTP/2", got.major)
	}

	other, err := xhttp.NewKeyPin(started.address, front.Leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	_, err = ask(t, xhttp.NewClient(xhttp.Config{Pin: other, Identity: always(front)}), started.url)
	if !errors.Is(err, xhttp.ErrPinMismatch) {
		t.Errorf("a transport with a pin of another key: %v, want ErrPinMismatch", err)
	}
}
