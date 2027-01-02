package xhttp_test

// The authority's contract, from xhttp's docs, from crypto/tls's for what a
// client can hold a server to (https://pkg.go.dev/crypto/tls#Config) and from
// crypto/x509's for a chain (https://pkg.go.dev/crypto/x509#Certificate.Verify):
//   - a transport that has an Authority completes a handshake with a server
//     whose certificate chains to the roots the authority's first function
//     returns, through the certificates the server presents with it, is
//     within its dates, is one for authenticating a server, and bears
//     exactly one URI, which the second function returns no error for; over
//     HTTP/1 and HTTP/2. No name in the certificate is held to the host that
//     was asked: a server that Roots alone would not trust, for its name, is
//     trusted;
//   - the first function is called at every handshake: roots that were
//     replaced are the ones the next connection is held to. A nil pool
//     vouches for no server;
//   - the second function is handed the URI of a certificate that passed
//     all the rest, and of no other. It is asked before the server has
//     shown that it holds the certificate's key: of a server that presents
//     a certificate of the authority without its key, which then completes
//     no handshake;
//   - a URI that does not read back as the certificate writes it (net/url
//     keeps no "#" that nothing follows, writes a scheme in lower case and
//     escapes a space) is refused before the function is asked: what it is
//     asked about is the certificate's URI to the byte;
//   - anything else is ErrAuthorityMismatch, which is no ErrHandshakeRefused,
//     has x509's error or the function's in its chain, and comes before
//     anything of the request is sent (crypto/tls, VerifyConnection: "If it
//     returns a non-nil error, the handshake is aborted");
//   - such a transport takes no proxy, the environment's included, and
//     panics when it is made with Roots, a Pin, a Proxy or Cleartext;
//     NewAuthority panics on a function that is nil;
//   - none of its connections outlives the server's certificate: an
//     exchange under way when it ends fails with ErrExpired, and the next
//     request makes a connection;
//   - it goes with an Identity.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

// billing is the URI the servers of these tests are known by.
const billing = "spiffe://example.org/billing"

var errNotBilling = errors.New("not the billing service")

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

// issued makes a certificate signed by authority, with the certificates
// above it that a server presents: for authenticating a server, in date
// until tomorrow, bearing the one URI billing and no host name, unless
// change says otherwise.
func issued(t *testing.T, authority tls.Certificate, change func(*x509.Certificate)) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "a server"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     tomorrow(),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		URIs:         named(t, billing),
	}

	if change != nil {
		change(template)
	}

	encoded, err := x509.CreateCertificate(rand.Reader, template, authority.Leaf, &key.PublicKey, authority.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}

	made := tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key, Leaf: leaf}

	// What a server presents above its own certificate: every signer up to
	// the root, which it leaves out.
	if !bytes.Equal(authority.Leaf.RawIssuer, authority.Leaf.RawSubject) {
		made.Certificate = append(made.Certificate, authority.Certificate...)
	}

	return made
}

// vouched is a server that presents the certificate it has at each
// handshake.
type vouched struct {
	address string
	current atomic.Pointer[tls.Certificate]

	// connections is how many it accepted, and requests how many it heard.
	connections, requests atomic.Int32
}

// serve starts a server that presents certificate, over HTTP/2 when major
// is 2, with what configure makes of its TLS. It answers with the serial
// number of the client's certificate, when it was presented one.
func serve(
	t *testing.T,
	certificate tls.Certificate,
	major int,
	configure func(*tls.Config),
	handler http.HandlerFunc,
) *vouched {
	t.Helper()

	made := &vouched{}
	made.current.Store(&certificate)

	if handler == nil {
		handler = func(w http.ResponseWriter, r *http.Request) {
			if len(r.TLS.PeerCertificates) != 0 {
				_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].SerialNumber.String())
			}
		}
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		made.requests.Add(1)

		handler(w, r)
	}))

	offered := []string{"http/1.1"}
	if major == 2 {
		offered = []string{"h2", "http/1.1"}
	}

	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Asked of every client, one that names no server included, which a
		// client that dials an address is: GetCertificate is not.
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			each := &tls.Config{
				Certificates: []tls.Certificate{*made.current.Load()},
				MinVersion:   tls.VersionTLS13,
				NextProtos:   offered,
			}

			if configure != nil {
				configure(each)
			}

			return each, nil
		},
	}

	server.EnableHTTP2 = major == 2
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			made.connections.Add(1)
		}
	}

	server.StartTLS()
	t.Cleanup(server.Close)

	made.address = server.URL

	return made
}

// intermediate makes an authority under authority, which signs certificates
// in its turn.
func intermediate(t *testing.T, authority tls.Certificate) tls.Certificate {
	t.Helper()

	return issued(t, authority, func(template *x509.Certificate) {
		template.KeyUsage, template.ExtKeyUsage = x509.KeyUsageCertSign, nil
		template.BasicConstraintsValid, template.IsCA = true, true
		template.URIs = nil
	})
}

// held is a handler that answers nothing until the test ends.
func held(t *testing.T) http.HandlerFunc {
	t.Helper()

	release := make(chan struct{})

	t.Cleanup(func() { close(release) })

	return func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
}

// expired checks that an exchange begun at started, on a connection one of
// whose certificates was four seconds from its end, ended in err for that.
func expired(t *testing.T, started time.Time, err error) {
	t.Helper()

	if !errors.Is(err, xhttp.ErrExpired) || errors.Is(err, xhttp.ErrStalled) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v, want ErrExpired and nothing else of the package's or the context's", err)
	}

	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("the request ended %v after it began, with a certificate four seconds from its end", took)
	}
}

// anyone accepts every server the authority vouches for.
func anyone(*url.URL) error { return nil }

// under is the authority of one pool that does not change.
func under(roots *x509.CertPool, accepts func(*url.URL) error) xhttp.Authority {
	return xhttp.NewAuthority(func() *x509.CertPool { return roots }, accepts)
}

// mismatched reports whether err is the authority's refusal and no other
// failure of a handshake.
func mismatched(err error) bool {
	return errors.Is(err, xhttp.ErrAuthorityMismatch) && !errors.Is(err, xhttp.ErrHandshakeRefused) &&
		!errors.Is(err, xhttp.ErrPinMismatch) && !notTrusted(err)
}

// TestAServerOfTheAuthorityIsTrustedByItsURI: a server whose certificate
// bears no host name, and which Roots alone does not trust for that, is
// trusted under the authority, and the program is asked about its URI.
func TestAServerOfTheAuthorityIsTrustedByItsURI(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		server := serve(t, issued(t, authority, nil), major, nil, nil)

		if _, err := ask(t, xhttp.NewClient(xhttp.Config{Roots: roots}), server.address); !notTrusted(err) {
			t.Fatalf("with Roots alone: %v, want a certificate that is not trusted, for its name", err)
		}

		var asked atomic.Pointer[url.URL]

		through := xhttp.NewClient(xhttp.Config{Authority: under(roots, func(identity *url.URL) error {
			seen := *identity
			asked.Store(&seen)

			// Its own to keep, and to change.
			identity.Path = "/ledger"

			return nil
		})})

		got, err := ask(t, through, server.address)
		if err != nil {
			t.Fatal(err)
		}

		if borne := got.state.PeerCertificates[0].URIs[0].String(); borne != billing {
			t.Errorf("the certificate of the response bears %s once the program changed what it was handed", borne)
		}

		if got.status != http.StatusOK || got.major != major {
			t.Errorf("the server answered %d over HTTP/%d, want 200 over HTTP/%d", got.status, got.major, major)
		}

		if identity := asked.Load(); identity == nil || identity.String() != billing {
			t.Errorf("the program was asked about %v, want %s", identity, billing)
		}

		if got.state == nil || len(got.state.PeerCertificates) == 0 || got.state.Version != tls.VersionTLS13 {
			t.Errorf(
				"Response.TLS = %+v, want the state of a TLS 1.3 connection with the server's certificate",
				got.state,
			)
		}
	})
}

// TestWhatAnAuthorityDoesNotVouchFor: a certificate of another authority,
// one out of its dates, one that is not for a server, and one that bears no
// URI or two are each ErrAuthorityMismatch with what x509 said in the chain,
// before the program is asked and before the server hears anything.
func TestWhatAnAuthorityDoesNotVouchFor(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)
	another, _ := vouching(t)

	invalid := func(reason x509.InvalidReason) func(error) bool {
		return func(err error) bool {
			found, is := errors.AsType[x509.CertificateInvalidError](err)

			return is && found.Reason == reason
		}
	}

	for name, refused := range map[string]struct {
		signer tls.Certificate
		change func(*x509.Certificate)
		// said is what the chain holds beside the sentinel, when x509 said
		// it.
		said func(error) bool
	}{
		"of another authority": {
			signer: another,
			said: func(err error) bool {
				_, is := errors.AsType[x509.UnknownAuthorityError](err)

				return is
			},
		},
		"past its dates": {
			signer: authority,
			change: func(template *x509.Certificate) { template.NotAfter = time.Now().Add(-time.Hour) },
			said:   invalid(x509.Expired),
		},
		"not for a server": {
			signer: authority,
			change: func(template *x509.Certificate) {
				template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			},
			said: invalid(x509.IncompatibleUsage),
		},
		"that bears no URI": {
			signer: authority,
			change: func(template *x509.Certificate) { template.URIs = nil },
		},
		"that bears two URIs": {
			signer: authority,
			change: func(template *x509.Certificate) {
				template.URIs = named(t, billing, "spiffe://example.org/ledger")
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := serve(t, issued(t, refused.signer, refused.change), 1, nil, nil)

			var asked atomic.Int32

			through := xhttp.NewClient(xhttp.Config{Authority: under(roots, func(*url.URL) error {
				asked.Add(1)

				return nil
			})})

			_, err := ask(t, through, server.address)
			if !mismatched(err) || (refused.said != nil && !refused.said(err)) {
				t.Errorf("%v, want ErrAuthorityMismatch and x509's own error where it has one", err)
			}

			if asked.Load() != 0 || server.requests.Load() != 0 {
				t.Errorf("the program was asked %d times and the server heard %d requests, want neither",
					asked.Load(), server.requests.Load())
			}
		})
	}
}

// TestAURITheProgramRefuses: it is ErrAuthorityMismatch with the program's
// own error in the chain, and the server hears nothing.
func TestAURITheProgramRefuses(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)

	server := serve(t, issued(t, authority, func(template *x509.Certificate) {
		template.URIs = named(t, "spiffe://example.org/ledger")
	}), 1, nil, nil)

	through := xhttp.NewClient(xhttp.Config{Authority: under(roots, func(identity *url.URL) error {
		if identity.String() != billing {
			return errNotBilling
		}

		return nil
	})})

	if _, err := ask(t, through, server.address); !mismatched(err) || !errors.Is(err, errNotBilling) {
		t.Errorf("%v, want ErrAuthorityMismatch and the program's own error", err)
	}

	if heard := server.requests.Load(); heard != 0 {
		t.Errorf("the server heard %d requests", heard)
	}
}

// TestTheProgramIsAskedBeforeTheServerProvesItsKey: a server that presents
// a certificate of the authority and holds another key is one the program
// is asked about, once, and then completes no handshake: the error is the
// handshake's, and not the authority's. With TLS 1.3, and with TLS 1.2.
func TestTheProgramIsAskedBeforeTheServerProvesItsKey(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)
	certificate, another := issued(t, authority, nil), issued(t, authority, nil)

	// A certificate of the authority, and the key of another.
	keyless := tls.Certificate{
		Certificate: certificate.Certificate, Leaf: certificate.Leaf, PrivateKey: another.PrivateKey,
	}

	for name, version := range map[string]uint16{"TLS 1.3": tls.VersionTLS13, "TLS 1.2": tls.VersionTLS12} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := serve(t, keyless, 1, func(config *tls.Config) {
				config.MinVersion, config.MaxVersion = version, version
			}, nil)

			var asked atomic.Int32

			through := xhttp.NewClient(xhttp.Config{
				MinTLS: xhttp.AnyClassical,
				Authority: under(roots, func(*url.URL) error {
					asked.Add(1)

					return nil
				}),
			})

			_, err := ask(t, through, server.address)
			if !errors.Is(err, xhttp.ErrHandshakeRefused) || errors.Is(err, xhttp.ErrAuthorityMismatch) {
				t.Errorf("a server without the key: %v, want ErrHandshakeRefused and no ErrAuthorityMismatch", err)
			}

			if times := asked.Load(); times != 1 {
				t.Errorf("the program was asked %d times about a server that proved nothing, want once", times)
			}

			if heard := server.requests.Load(); heard != 0 {
				t.Errorf("a server without the key heard %d requests", heard)
			}
		})
	}
}

// spelling is the names of a certificate, written by hand: one URI, as it is
// given. A template's own URIs are written as net/url writes them.
func spelling(t *testing.T, written string) pkix.Extension {
	t.Helper()

	names, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(written)}})
	if err != nil {
		t.Fatal(err)
	}

	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: names}
}

// TestAURIThatDoesNotReadBackAsItIsWritten: two spellings that read alike
// are not both the certificate's. One that net/url does not keep is
// ErrAuthorityMismatch before the program is asked, so that it is never
// asked about a URI another certificate could spell otherwise; the spelling
// that reads back, written the same way, is the server's.
func TestAURIThatDoesNotReadBackAsItIsWritten(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)

	for name, spelled := range map[string]struct {
		written string
		kept    bool
	}{
		"as it reads":                 {written: billing, kept: true},
		"a # that nothing follows":    {written: billing + "#"},
		"a scheme in capitals":        {written: "SPIFFE://example.org/billing"},
		"a space that is not escaped": {written: "spiffe://example.org/bill ing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := serve(t, issued(t, authority, func(template *x509.Certificate) {
				template.URIs = nil
				template.ExtraExtensions = []pkix.Extension{spelling(t, spelled.written)}
			}), 1, nil, nil)

			var asked atomic.Int32

			through := xhttp.NewClient(xhttp.Config{Authority: under(roots, func(*url.URL) error {
				asked.Add(1)

				return nil
			})})

			_, err := ask(t, through, server.address)

			if spelled.kept {
				if err != nil || asked.Load() != 1 {
					t.Errorf("%v, the program asked %d times; want an answer, and the program asked once",
						err, asked.Load())
				}

				return
			}

			if !mismatched(err) || asked.Load() != 0 || server.requests.Load() != 0 {
				t.Errorf("%v, the program asked %d times, %d requests heard; want ErrAuthorityMismatch and neither",
					err, asked.Load(), server.requests.Load())
			}
		})
	}
}

// TestTheRootsAreAskedAtEveryHandshake: the roots that were replaced are the
// ones the next connection is held to, and no pool vouches for no one.
func TestTheRootsAreAskedAtEveryHandshake(t *testing.T) {
	t.Parallel()

	first, firstRoots := vouching(t)
	second, secondRoots := vouching(t)

	ofFirst := serve(t, issued(t, first, nil), 1, nil, nil)
	ofSecond := serve(t, issued(t, second, nil), 1, nil, nil)

	var current atomic.Pointer[x509.CertPool]

	current.Store(firstRoots)

	through := xhttp.NewClient(xhttp.Config{Authority: xhttp.NewAuthority(current.Load, anyone)})

	// trusted asks each server over a connection of its own, and reports
	// which answered.
	trusted := func(when string, wantFirst, wantSecond bool) {
		t.Helper()

		through.CloseIdleConnections()

		_, errFirst := ask(t, through, ofFirst.address)
		_, errSecond := ask(t, through, ofSecond.address)

		for _, got := range []struct {
			err  error
			want bool
		}{{errFirst, wantFirst}, {errSecond, wantSecond}} {
			if (got.err == nil) != got.want || (got.err != nil && !mismatched(got.err)) {
				t.Errorf("%s: %v, %v; want the first trusted %t, the second %t, and ErrAuthorityMismatch otherwise",
					when, errFirst, errSecond, wantFirst, wantSecond)

				return
			}
		}
	}

	trusted("under the first roots", true, false)

	current.Store(secondRoots)
	trusted("once the roots are the second's", false, true)

	current.Store(nil)
	trusted("with no roots", false, false)
}

// TestNoPoolIsNotTheSystemsRoots: x509 takes no pool for the system's
// roots, and an authority does not. The request is made by this test binary
// run again, in a process whose system's roots are the test's own authority:
// with no pool the server is refused, and with the system's pool, handed
// over on purpose, the same server answers.
func TestNoPoolIsNotTheSystemsRoots(t *testing.T) {
	t.Parallel()

	const target = "XHTTP_TEST_NO_POOL"

	if server := os.Getenv(target); server != "" {
		none := xhttp.NewClient(xhttp.Config{Authority: under(nil, anyone)})

		if _, err := ask(t, none, server); !mismatched(err) {
			t.Errorf("with no pool: %v, want ErrAuthorityMismatch", err)
		}

		systems, err := x509.SystemCertPool()
		if err != nil {
			t.Fatal(err)
		}

		if _, err = ask(t, xhttp.NewClient(xhttp.Config{Authority: under(systems, anyone)}), server); err != nil {
			t.Errorf("with the system's pool: %v, want an answer: these are not the roots the test set", err)
		}

		return
	}

	authority, _ := vouching(t)
	server := serve(t, issued(t, authority, nil), 1, nil, nil)

	roots := filepath.Join(t.TempDir(), "roots.pem")
	written := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Certificate[0]})

	if err := os.WriteFile(roots, written, 0o600); err != nil {
		t.Fatal(err)
	}

	again := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNoPoolIsNotTheSystemsRoots$")

	// The variable is the system's roots on Linux; the setting has macOS
	// and Windows take it too.
	again.Env = append(os.Environ(),
		"SSL_CERT_FILE="+roots, "SSL_CERT_DIR=", "GODEBUG=x509sslcertoverrideplatform=1",
		target+"="+server.address,
	)

	if output, err := again.CombinedOutput(); err != nil {
		t.Fatalf("the second run: %v\n%s", err, output)
	}

	if heard := server.requests.Load(); heard != 1 {
		t.Errorf("the server heard %d requests, want the one made under the system's pool", heard)
	}
}

// TestACertificateUnderAnIntermediate: the chain is made through what the
// server presents with its certificate, and is not made without it.
func TestACertificateUnderAnIntermediate(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)

	whole := issued(t, intermediate(t, authority), nil)

	alone := whole
	alone.Certificate = whole.Certificate[:1]

	through := xhttp.NewClient(xhttp.Config{Authority: under(roots, anyone)})

	if _, err := ask(t, through, serve(t, whole, 1, nil, nil).address); err != nil {
		t.Errorf("a server that presents its intermediate: %v", err)
	}

	if _, err := ask(t, through, serve(t, alone, 1, nil, nil).address); !mismatched(err) {
		t.Errorf("a server that presents its certificate alone: %v, want ErrAuthorityMismatch", err)
	}
}

// TestAnAuthorityExcludesWhatItReplaces: a Config that has an Authority and
// Roots, a Pin, a Proxy or Cleartext panics, and so does an Authority made
// without one of its functions.
func TestAnAuthorityExcludesWhatItReplaces(t *testing.T) {
	t.Parallel()

	panics := func(run func()) (panicked bool) {
		defer func() { panicked = recover() != nil }()

		run()

		return false
	}

	if !panics(func() { xhttp.NewAuthority(nil, anyone) }) ||
		!panics(func() { xhttp.NewAuthority(x509.NewCertPool, nil) }) {
		t.Error("NewAuthority did not panic on a function that is nil")
	}

	authority := xhttp.NewAuthority(x509.NewCertPool, anyone)
	pin := pinned(t, "device.test", strings.Repeat("ab", sha256.Size))

	for name, with := range map[string]func(*xhttp.Config){
		"Roots":     func(config *xhttp.Config) { config.Roots = x509.NewCertPool() },
		"a Pin":     func(config *xhttp.Config) { config.Pin = pin },
		"a Proxy":   func(config *xhttp.Config) { config.Proxy = http.ProxyFromEnvironment },
		"Cleartext": func(config *xhttp.Config) { config.Cleartext = true },
	} {
		excluded := xhttp.Config{Authority: authority}
		with(&excluded)

		if !panics(func() { xhttp.NewTransport(excluded) }) {
			t.Errorf("an Authority with %s: NewTransport did not panic", name)
		}
	}

	for name, config := range map[string]xhttp.Config{
		"alone":            {Authority: authority},
		"with an Identity": {Authority: authority, Identity: always(&tls.Certificate{})},
		"with the rest": {
			Authority: authority, MinTLS: xhttp.AnyClassical, UserAgent: "contract/1", StallTimeout: -1, Offline: true,
		},
	} {
		if panics(func() { xhttp.NewTransport(config) }) {
			t.Errorf("an Authority %s: NewTransport panicked", name)
		}
	}
}

// TestATransportWithAnAuthorityTakesNoProxy: the environment's proxy is not
// asked. As for a pinned transport, the request is made by this test binary
// run again, with an environment of its own, for an address where nothing
// answers.
func TestATransportWithAnAuthorityTakesNoProxy(t *testing.T) {
	t.Parallel()

	const target = "XHTTP_TEST_VOUCHED"

	if server := os.Getenv(target); server != "" {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		through := xhttp.NewClient(xhttp.Config{Authority: under(x509.NewCertPool(), anyone)})

		if _, err := get(ctx, t, through, (&url.URL{Scheme: "https", Host: server}).String()); err == nil {
			t.Error("a request for an address where nothing answers was answered")
		}

		return
	}

	proxy := proxying(t, false)

	again := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestATransportWithAnAuthorityTakesNoProxy$")

	again.Env = append(os.Environ(),
		"HTTPS_PROXY="+proxy.server.URL, "https_proxy="+proxy.server.URL,
		"NO_PROXY=", "no_proxy=",
		target+"=192.0.2.1",
	)

	if output, err := again.CombinedOutput(); err != nil {
		t.Fatalf("the second run: %v\n%s", err, output)
	}

	if seen := proxy.took(); len(seen) != 0 {
		t.Errorf("the proxy the environment names was asked %+v by a transport with an Authority", seen)
	}
}

// TestAConnectionEndsWithTheServersCertificate: a connection that is kept
// ends when the server's certificate does, and the next request makes a new
// one, to a server that has renewed its own by then.
func TestAConnectionEndsWithTheServersCertificate(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		// The brief one last: its time runs from here.
		renewed := issued(t, authority, nil)
		brief := issued(t, authority, func(template *x509.Certificate) { template.NotAfter = soon() })

		server := serve(t, brief, major, nil, nil)
		through := xhttp.NewClient(xhttp.Config{Authority: under(roots, anyone)})

		if _, err := ask(t, through, server.address); err != nil {
			t.Fatalf("before the server's certificate ends: %v", err)
		}

		server.current.Store(&renewed)

		// Past the end, by more than a clock is off by.
		time.Sleep(time.Until(brief.Leaf.NotAfter) + 300*time.Millisecond)

		if _, err := ask(t, through, server.address); err != nil {
			t.Fatalf("after the server's certificate ended: %v", err)
		}

		if made := server.connections.Load(); made != 2 {
			t.Errorf("the server accepted %d connections, want 2: one for each of its certificates", made)
		}
	})
}

// TestAnExchangeUnderWayWhenTheServersCertificateEnds: it fails with
// ErrExpired, which is no stall and no error of the caller's context.
func TestAnExchangeUnderWayWhenTheServersCertificateEnds(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		// Under an intermediate that ends tomorrow: the end is the server's
		// own certificate's, and not that of what signed it.
		brief := issued(t, intermediate(t, authority), func(template *x509.Certificate) {
			template.NotAfter = soon()
		})

		server := serve(t, brief, major, nil, held(t))

		started := time.Now()

		_, err := ask(t, xhttp.NewClient(xhttp.Config{Authority: under(roots, anyone)}), server.address)

		expired(t, started, err)
	})
}

// TestAConnectionEndsWithTheFirstOfItsTwoCertificates: with an Identity and
// an Authority, an exchange under way ends when the first of the two
// certificates does, the client's or the server's.
func TestAConnectionEndsWithTheFirstOfItsTwoCertificates(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)

	for name, ends := range map[string]struct{ clients, servers func() time.Time }{
		"the client's": {clients: soon, servers: tomorrow},
		"the server's": {clients: tomorrow, servers: soon},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			eachVersion(t, func(t *testing.T, major int) {
				t.Helper()

				certificate, _ := client(t, authority, ends.clients())
				presented := issued(t, authority, func(template *x509.Certificate) {
					template.NotAfter = ends.servers()
				})

				// A server that reads no date: what ends the connection is
				// the client.
				server := serve(t, presented, major, func(config *tls.Config) {
					config.ClientAuth = tls.RequireAnyClientCert
				}, held(t))

				through := xhttp.NewClient(xhttp.Config{
					Authority: under(roots, anyone),
					Identity:  always(certificate),
				})

				started := time.Now()

				_, err := ask(t, through, server.address)

				expired(t, started, err)
			})
		})
	}
}

// TestAnAuthorityGoesWithAnIdentity: each side is known to the other by a
// certificate of the same authority.
func TestAnAuthorityGoesWithAnIdentity(t *testing.T) {
	t.Parallel()

	authority, roots := vouching(t)
	certificate, serial := client(t, authority, tomorrow())

	eachVersion(t, func(t *testing.T, major int) {
		t.Helper()

		server := serve(t, issued(t, authority, nil), major, func(config *tls.Config) {
			config.ClientAuth, config.ClientCAs = tls.RequireAndVerifyClientCert, roots
		}, nil)

		through := xhttp.NewClient(xhttp.Config{Authority: under(roots, anyone), Identity: always(certificate)})

		got, err := ask(t, through, server.address)
		if err != nil {
			t.Fatal(err)
		}

		if got.body != serial || got.major != major {
			t.Errorf("the server saw the certificate %q over HTTP/%d, want %s over HTTP/%d",
				got.body, got.major, serial, major)
		}
	})
}
