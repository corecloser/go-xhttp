package xhttp_test

// The contract of UnverifiedFingerprint, from its documentation:
//   - it returns the SHA-256 of the certificate the server presents, in the
//     form NewPin takes: a transport pinned to what it returned reaches that
//     server;
//   - whatever the certificate says of names, dates and signers, and
//     whatever the server speaks that a pinned transport reaches at any
//     level, RSA key exchange alone included;
//   - it presents the name and the protocols a pinned transport does: a
//     server that chooses its certificate by either is read as it is reached.
//     The name is the one it is written with, capitals included;
//   - it presents no certificate: a server that asks for one before it ends
//     the handshake, as TLS 1.2 has it, is ErrHandshakeRefused; one that
//     asks after, as TLS 1.3 has it, is read;
//   - the server holds the key of what is returned: one that presents a
//     certificate without its key is ErrHandshakeRefused, and nothing is
//     returned;
//   - it sends no request, and closes the connection;
//   - a server that is not written as NewPin takes one is ErrPin, and
//     nothing is dialed;
//   - ctx bounds it: before the connection, and in a handshake the server
//     leaves waiting, which is then the context's error and not
//     ErrHandshakeRefused;
//   - it takes no proxy (TestAPinnedTransportTakesNoProxy).

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

// TestTheFingerprintReadIsTheOneToPin: of a certificate that is past its
// dates and bears no name, on servers of each TLS a pinned transport
// reaches; what is read is what the test made, a transport pinned to it
// reaches the server, and reading it sent no request.
func TestTheFingerprintReadIsTheOneToPin(t *testing.T) {
	t.Parallel()

	modern, modernPrint := device(t, nil)
	old, oldPrint := oldDevice(t)

	for name, server := range map[string]struct {
		certificate tls.Certificate
		fingerprint string
		offer       *tls.Config
	}{
		"TLS 1.3":                   {modern, modernPrint, &tls.Config{MinVersion: tls.VersionTLS13}},
		"TLS 1.2":                   {modern, modernPrint, rsaAlone()},
		"TLS 1.2, an RSA key":       {old, oldPrint, rsaAlone()},
		"RSA key exchange alone":    {old, oldPrint, rsaAlone(tls.TLS_RSA_WITH_AES_256_GCM_SHA384)},
		"RSA key exchange, AES-128": {old, oldPrint, rsaAlone(tls.TLS_RSA_WITH_AES_128_GCM_SHA256)},
	} {
		address, heard, _ := offering(t, server.certificate, server.offer)

		read, err := xhttp.UnverifiedFingerprint(t.Context(), address)
		if err != nil || read != server.fingerprint {
			t.Errorf("%s: read %q, %v; want %s", name, read, err, server.fingerprint)

			continue
		}

		if heard.Load() != 0 {
			t.Errorf("%s: reading the fingerprint sent %d requests", name, heard.Load())
		}

		if status, err := reach(t, address, read, xhttp.Obsolete); err != nil || status != http.StatusOK {
			t.Errorf("%s: pinned to what was read: %d, %v; want 200", name, status, err)
		}
	}
}

// TestTheFingerprintIsOfTheNameAsked: a server that presents one certificate
// to a client that names it and another to one that does not is read under
// the name it is written with, which is the one a pinned transport gives.
func TestTheFingerprintIsOfTheNameAsked(t *testing.T) {
	t.Parallel()

	named, namedPrint := device(t, nil)
	unnamed, unnamedPrint := device(t, nil)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	// crypto/tls asks GetCertificate of a client that names a server, and
	// presents the first of Certificates to one that names none.
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{unnamed},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName == "localhost" {
				return &named, nil
			}

			return &unnamed, nil
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))

	for address, want := range map[string]string{
		net.JoinHostPort("localhost", port): namedPrint,
		net.JoinHostPort("127.0.0.1", port): unnamedPrint,
	} {
		read, err := xhttp.UnverifiedFingerprint(t.Context(), address)
		if err != nil || read != want {
			t.Errorf("%s: read %q, %v; want %s", address, read, err, want)

			continue
		}

		client := xhttp.NewClient(xhttp.Config{Pin: pinned(t, address, read)})

		if status, err := get(t.Context(), t, client, "https://"+address); err != nil || status != http.StatusOK {
			t.Errorf("%s, pinned to what was read: %d, %v; want 200", address, status, err)
		}
	}
}

// capitals is a name written with capitals that this host's resolver reads
// as this host, with no DNS: which name that is depends on the resolver,
// Go's own or the system's.
func capitals(t *testing.T) string {
	t.Helper()

	for _, name := range []string{"LocalHost", "0X7F.1"} {
		found, err := net.DefaultResolver.LookupHost(t.Context(), name)
		if err == nil && slices.Contains(found, "127.0.0.1") {
			return name
		}
	}

	t.Skip("this host's resolver reads no name with capitals as this host")

	return ""
}

// TestTheFingerprintIsReadUnderTheNameAsItIsWritten: a server written with
// capitals is asked by that name, as a pinned transport and a pinned dialer
// ask it, and not by the name in lower case.
func TestTheFingerprintIsReadUnderTheNameAsItIsWritten(t *testing.T) {
	t.Parallel()

	certificate, fingerprint := device(t, nil)

	var asked atomic.Pointer[string]

	server := httptest.NewUnstartedServer(http.HandlerFunc(ok))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			asked.Store(&hello.ServerName)

			return nil, nil //nolint:nilnil // crypto/tls's way to say: the Config it has
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))

	name := capitals(t)
	address := net.JoinHostPort(name, port)
	pin := pinned(t, address, fingerprint)

	// last is the name the server was last asked by.
	last := func() string {
		if heard := asked.Swap(nil); heard != nil {
			return *heard
		}

		return "no name"
	}

	if status, err := through(t, pin, "https://"+address); err != nil || status != http.StatusOK {
		t.Fatalf("a transport pinned to %s: %d, %v; want 200", address, status, err)
	}

	if reached := last(); reached != name {
		t.Errorf("a pinned transport asked the server by %q, want %q", reached, name)
	}

	conn, err := xhttp.NewDialer(xhttp.Config{Pin: pin}).DialContext(t.Context(), "tcp", address)
	if err != nil {
		t.Fatalf("a dialer pinned to %s: %v", address, err)
	}

	_ = conn.Close()

	if dialed := last(); dialed != name {
		t.Errorf("a pinned dialer asked the server by %q, want %q", dialed, name)
	}

	if read, err := xhttp.UnverifiedFingerprint(t.Context(), address); err != nil || read != fingerprint {
		t.Fatalf("read %q, %v; want %s", read, err, fingerprint)
	}

	if read := last(); read != name {
		t.Errorf("UnverifiedFingerprint asked the server by %q, want %q, as a pinned transport does", read, name)
	}
}

// TestTheFingerprintIsOfTheProtocolsOffered: a server that presents one
// certificate to a client that offers protocols and another to one that
// offers none is read as a pinned transport, which offers them, reaches it.
func TestTheFingerprintIsOfTheProtocolsOffered(t *testing.T) {
	t.Parallel()

	spoken, spokenPrint := device(t, nil)
	mute, _ := device(t, nil)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	// crypto/tls asks GetCertificate of a client that names a server: the
	// server is read by a name.
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if len(hello.SupportedProtos) != 0 {
				return &spoken, nil
			}

			return &mute, nil
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	address := net.JoinHostPort("localhost", port)

	read, err := xhttp.UnverifiedFingerprint(t.Context(), address)
	if err != nil || read != spokenPrint {
		t.Fatalf("read %q, %v; want %s, of the certificate for a client that offers protocols", read, err, spokenPrint)
	}

	client := xhttp.NewClient(xhttp.Config{Pin: pinned(t, address, read)})

	if status, err := get(t.Context(), t, client, "https://"+address); err != nil || status != http.StatusOK {
		t.Errorf("pinned to what was read: %d, %v; want 200", status, err)
	}
}

// TestAServerThatAsksForACertificateIsReadWhenItAsksAfter: nothing is
// presented to a server that asks for the client's certificate. TLS 1.3
// asks once the client has ended its handshake, and the server is read;
// TLS 1.2 asks before, and ends the handshake itself.
func TestAServerThatAsksForACertificateIsReadWhenItAsksAfter(t *testing.T) {
	t.Parallel()

	certificate, fingerprint := device(t, nil)

	after := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	before := rsaAlone()
	before.ClientAuth = tls.RequireAnyClientCert

	address, heard, _ := offering(t, certificate, after)

	read, err := xhttp.UnverifiedFingerprint(t.Context(), address)
	if err != nil || read != fingerprint || heard.Load() != 0 {
		t.Errorf("TLS 1.3: read %q, %v, %d requests; want %s, none", read, err, heard.Load(), fingerprint)
	}

	address, _, _ = offering(t, certificate, before)

	read, err = xhttp.UnverifiedFingerprint(t.Context(), address)
	if read != "" || !errors.Is(err, xhttp.ErrHandshakeRefused) {
		t.Errorf("TLS 1.2: read %q, %v; want nothing, ErrHandshakeRefused", read, err)
	}
}

// TestNoFingerprintOfAServerWithoutTheKey: a server that presents a
// certificate and holds another key, in TLS 1.3, in TLS 1.2 and by RSA key
// exchange, completes no handshake, and what it presented is not returned.
func TestNoFingerprintOfAServerWithoutTheKey(t *testing.T) {
	t.Parallel()

	modern, _ := device(t, nil)
	otherModern, _ := device(t, nil)
	old, _ := oldDevice(t)
	otherOld, _ := oldDevice(t)

	for name, impostor := range map[string]struct {
		keyless tls.Certificate
		offer   *tls.Config
	}{
		"TLS 1.3": {
			tls.Certificate{Certificate: modern.Certificate, Leaf: modern.Leaf, PrivateKey: otherModern.PrivateKey},
			&tls.Config{MinVersion: tls.VersionTLS13},
		},
		"TLS 1.2": {
			tls.Certificate{Certificate: modern.Certificate, Leaf: modern.Leaf, PrivateKey: otherModern.PrivateKey},
			rsaAlone(),
		},
		"RSA key exchange": {
			tls.Certificate{Certificate: old.Certificate, Leaf: old.Leaf, PrivateKey: otherOld.PrivateKey},
			rsaAlone(tls.TLS_RSA_WITH_AES_256_GCM_SHA384),
		},
	} {
		address, _, _ := offering(t, impostor.keyless, impostor.offer)

		read, err := xhttp.UnverifiedFingerprint(t.Context(), address)
		if read != "" || !errors.Is(err, xhttp.ErrHandshakeRefused) {
			t.Errorf("%s, a server without the key: read %q, %v; want nothing, ErrHandshakeRefused", name, read, err)
		}
	}
}

// TestAFingerprintReadClosesItsConnection: once the fingerprint is read the
// server is sent nothing, and its connection is closed: its next read ends
// with the connection, and not with its own deadline.
func TestAFingerprintReadClosesItsConnection(t *testing.T) {
	t.Parallel()

	certificate, fingerprint := device(t, nil)

	type end struct {
		read int
		err  error
	}

	ended := make(chan end, 1)

	address := answeringEachConnection(t, func(conn net.Conn) {
		secured := tls.Server(conn, presents(certificate))

		if err := secured.HandshakeContext(t.Context()); err != nil {
			ended <- end{err: err}

			return
		}

		read, err := secured.Read(make([]byte, 64))
		ended <- end{read, err}
	})

	read, err := xhttp.UnverifiedFingerprint(t.Context(), address)
	if err != nil || read != fingerprint {
		t.Fatalf("read %q, %v; want %s", read, err, fingerprint)
	}

	select {
	case seen := <-ended:
		if seen.read != 0 || seen.err == nil || errors.Is(seen.err, os.ErrDeadlineExceeded) {
			t.Errorf("the server read %d bytes, then %v; want none, and the connection closed", seen.read, seen.err)
		}
	case <-time.After(40 * time.Second):
		t.Fatal("the server's read of the connection never ended")
	}
}

// TestAFingerprintIsReadOfAServerAsAPinNamesOne: what NewPin does not take
// for a server is ErrPin here too.
func TestAFingerprintIsReadOfAServerAsAPinNamesOne(t *testing.T) {
	t.Parallel()

	for _, server := range []string{
		"", "https://device.test", "device.test:0", "device.test:port", "device.test/path", "user@device.test",
		"::1", "[::1%lo0]:443", "device .test",
	} {
		read, err := xhttp.UnverifiedFingerprint(t.Context(), server)
		if read != "" || !errors.Is(err, xhttp.ErrPin) {
			t.Errorf("%q: read %q, %v; want nothing, ErrPin", server, read, err)
		}

		if _, err = xhttp.NewPin(server, strings.Repeat("ab", 32)); !errors.Is(err, xhttp.ErrPin) {
			t.Errorf("%q: NewPin takes it (%v), and UnverifiedFingerprint does not", server, err)
		}
	}
}

// TestReadingAFingerprintEndsWithItsContext: before anything is dialed when
// the context has ended, and in the handshake when the server accepts the
// connection and says nothing, by the context's error alone whether it
// expired or was cancelled. A server nobody listens at is the dialing's
// error, and none of TLS.
func TestReadingAFingerprintEndsWithItsContext(t *testing.T) {
	t.Parallel()

	var accepted atomic.Int32

	silent, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = silent.Close() })

	go func() {
		for {
			conn, acceptErr := silent.Accept()
			if acceptErr != nil {
				return
			}

			accepted.Add(1)
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	ended, cancel := context.WithCancel(t.Context())
	cancel()

	read, err := xhttp.UnverifiedFingerprint(ended, silent.Addr().String())
	if read != "" || !errors.Is(err, context.Canceled) || accepted.Load() != 0 {
		t.Errorf("a context that has ended: read %q, %v, %d connections; want context.Canceled, none",
			read, err, accepted.Load())
	}

	const patience = 100 * time.Millisecond

	brief, cancel := context.WithTimeout(t.Context(), patience)
	defer cancel()

	started := time.Now()

	read, err = xhttp.UnverifiedFingerprint(brief, silent.Addr().String())
	if read != "" || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, xhttp.ErrHandshakeRefused) {
		t.Errorf("a silent server: read %q, %v; want context.DeadlineExceeded alone", read, err)
	}

	if waited := time.Since(started); waited > 50*patience {
		t.Errorf("a silent server was waited on for %v, past a context of %v", waited, patience)
	}

	cut, cancel := context.WithCancel(t.Context())
	defer cancel()

	time.AfterFunc(patience, cancel)

	read, err = xhttp.UnverifiedFingerprint(cut, silent.Addr().String())
	if read != "" || !errors.Is(err, context.Canceled) || errors.Is(err, xhttp.ErrHandshakeRefused) {
		t.Errorf("a silent server, the read cancelled: read %q, %v; want context.Canceled alone", read, err)
	}

	nobody := silent.Addr().String()
	_ = silent.Close()

	read, err = xhttp.UnverifiedFingerprint(t.Context(), nobody)
	if read != "" || err == nil || errors.Is(err, xhttp.ErrHandshakeRefused) || errors.Is(err, xhttp.ErrPin) {
		t.Errorf("a server nobody listens at: read %q, %v; want the dialing's error", read, err)
	}
}
