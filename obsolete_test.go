package xhttp_test

// The contract of the Obsolete level, from RFC 5246 (in an RSA key exchange
// the client "generates a 48-byte premaster secret, encrypts it using the
// public key from the server's certificate", section 7.4.7.1: whoever holds
// that key reads every session recorded) and crypto/tls (the suites of that
// exchange are among InsecureCipherSuites, and a client offers one only when
// its Config.CipherSuites names it):
//   - a server of TLS 1.2 that agrees its keys by RSA and nothing else, with
//     AES-GCM, is reached at Obsolete and at no other level: at AnyClassical the
//     handshake is ErrHandshakeRefused, and the server hears nothing;
//   - one that has only RSA with a cipher that is not AES-GCM is not reached
//     at Obsolete either;
//   - Obsolete gives up nothing else: every server AnyClassical reaches is reached,
//     and one that offers a better exchange as well agrees its keys by that;
//   - a server that presents the pinned certificate without its key completes
//     no handshake, in this exchange as in any;
//   - it is for a pinned server: NewTransport panics at Obsolete without a
//     Pin, whatever else the Config has, and a listener has no such level.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

// oldDevice makes the certificate of a device that has an RSA key, signed by
// that key: an RSA key exchange takes no other. It returns the certificate
// with its key, and its SHA-256 in hexadecimal.
func oldDevice(t *testing.T) (tls.Certificate, string) {
	t.Helper()

	const bits = 2048

	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "an old device"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		// What each exchange asks of the key: to decrypt in RSA's, to sign
		// in every other.
		KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
	}

	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(encoded)

	return tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key, Leaf: leaf}, hex.EncodeToString(sum[:])
}

// offering starts a server that presents certificate under offer, and
// returns its host and port, the count of the requests it hears and the
// cipher suite of the last.
func offering(t *testing.T, certificate tls.Certificate, offer *tls.Config) (string, *atomic.Int32, *atomic.Uint32) {
	t.Helper()

	var (
		heard atomic.Int32
		suite atomic.Uint32
	)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		heard.Add(1)
		suite.Store(uint32(r.TLS.CipherSuite))
	}))
	server.TLS = offer.Clone()
	server.TLS.Certificates = []tls.Certificate{certificate}
	server.StartTLS()
	t.Cleanup(server.Close)

	return strings.TrimPrefix(server.URL, "https://"), &heard, &suite
}

// rsaAlone is what a server offers that has TLS 1.2 and the suites given,
// and nothing else.
func rsaAlone(suites ...uint16) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: suites}
}

// reach asks a server for its root through a transport pinned to it at
// level, which takes the key an old device has.
func reach(t *testing.T, server, fingerprint string, level xhttp.TLSLevel) (int, error) {
	t.Helper()

	client := xhttp.NewClient(
		xhttp.Config{Pin: pinned(t, server, fingerprint), MinTLS: level, MinKeys: xhttp.AnyKeys},
	)

	return get(t.Context(), t, client, "https://"+server)
}

// TestObsoleteReachesAServerOfRSAKeyExchangeAlone: with AES-GCM, of either
// size, and by that suite; no other level does, and the server hears nothing
// of a client at AnyClassical.
func TestObsoleteReachesAServerOfRSAKeyExchangeAlone(t *testing.T) {
	t.Parallel()

	certificate, fingerprint := oldDevice(t)

	for _, offered := range []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384} {
		name := tls.CipherSuiteName(offered)
		server, heard, suite := offering(t, certificate, rsaAlone(offered))

		for _, level := range []xhttp.TLSLevel{xhttp.StrongestPostQuantum, xhttp.AnyPostQuantum, xhttp.StrongClassical, xhttp.AnyClassical} {
			_, err := reach(t, server, fingerprint, level)
			if !errors.Is(err, xhttp.ErrHandshakeRefused) || errors.Is(err, xhttp.ErrPinMismatch) {
				t.Errorf("%s, level %d: %v, want ErrHandshakeRefused alone", name, level, err)
			}
		}

		if heard.Load() != 0 {
			t.Errorf("%s: the server heard %d requests of clients below Obsolete", name, heard.Load())
		}

		status, err := reach(t, server, fingerprint, xhttp.Obsolete)
		if err != nil || status != http.StatusOK || heard.Load() != 1 {
			t.Fatalf("%s, Obsolete: %d, %v, heard %d times; want 200, once", name, status, err, heard.Load())
		}

		if got := uint16(suite.Load()); got != offered {
			t.Errorf("%s, Obsolete: the session is under %s", name, tls.CipherSuiteName(got))
		}
	}
}

// TestObsoleteOffersNoOtherObsoleteSuite: a server that has RSA key exchange
// with a cipher that is not AES-GCM, and nothing else, is not reached.
func TestObsoleteOffersNoOtherObsoleteSuite(t *testing.T) {
	t.Parallel()

	certificate, fingerprint := oldDevice(t)

	for _, offered := range []uint16{
		tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_RC4_128_SHA,
	} {
		server, heard, _ := offering(t, certificate, rsaAlone(offered))

		_, err := reach(t, server, fingerprint, xhttp.Obsolete)
		if !errors.Is(err, xhttp.ErrHandshakeRefused) || heard.Load() != 0 {
			t.Errorf("%s alone: %v, heard %d times; want ErrHandshakeRefused, and nothing heard",
				tls.CipherSuiteName(offered), err, heard.Load())
		}
	}
}

// TestObsoleteGivesUpNothingElse: what AnyClassical reaches, Obsolete reaches, and
// a server that offers a better exchange beside RSA's is not brought down to
// RSA's.
func TestObsoleteGivesUpNothingElse(t *testing.T) {
	t.Parallel()

	certificate, fingerprint := oldDevice(t)

	withRSA := []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384}
	for _, suite := range tls.CipherSuites() {
		withRSA = append(withRSA, suite.ID)
	}

	for name, offer := range map[string]*tls.Config{
		"Go's own offer":                     {MinVersion: tls.VersionTLS12},
		"TLS 1.3 alone":                      {MinVersion: tls.VersionTLS13},
		"TLS 1.2 alone":                      rsaAlone(),
		"TLS 1.2, Go's own suites and RSA's": rsaAlone(withRSA...),
	} {
		server, heard, suite := offering(t, certificate, offer)

		for _, level := range []xhttp.TLSLevel{xhttp.AnyClassical, xhttp.Obsolete} {
			before := heard.Load()

			status, err := reach(t, server, fingerprint, level)
			if err != nil || status != http.StatusOK || heard.Load() != before+1 {
				t.Errorf("%s, level %d: %d, %v; want 200", name, level, status, err)
			}

			agreed := uint16(suite.Load())
			if strings.HasPrefix(tls.CipherSuiteName(agreed), "TLS_RSA_") {
				t.Errorf("%s, level %d: the session is under %s", name, level, tls.CipherSuiteName(agreed))
			}
		}
	}
}

// TestObsoleteWithoutTheKeyCompletesNoHandshake: a server that presents the
// pinned certificate and holds another key cannot read what the client
// encrypted to the certificate's, and hears nothing.
func TestObsoleteWithoutTheKeyCompletesNoHandshake(t *testing.T) {
	t.Parallel()

	certificate, fingerprint := oldDevice(t)
	another, _ := oldDevice(t)

	keyless := tls.Certificate{
		Certificate: certificate.Certificate, Leaf: certificate.Leaf, PrivateKey: another.PrivateKey,
	}

	server, heard, _ := offering(t, keyless, rsaAlone(tls.TLS_RSA_WITH_AES_256_GCM_SHA384))

	_, err := reach(t, server, fingerprint, xhttp.Obsolete)
	if !errors.Is(err, xhttp.ErrHandshakeRefused) || errors.Is(err, xhttp.ErrPinMismatch) || heard.Load() != 0 {
		t.Errorf("a server without the pinned key: %v, heard %d times; want ErrHandshakeRefused alone, nothing heard",
			err, heard.Load())
	}
}

// TestObsoleteIsForAPinnedServer: NewTransport panics at Obsolete on a
// Config with no Pin, whatever it trusts its servers by, and not on one
// with a Pin.
func TestObsoleteIsForAPinnedServer(t *testing.T) {
	t.Parallel()

	panics := func(config xhttp.Config) (panicked bool) {
		defer func() { panicked = recover() != nil }()

		xhttp.NewTransport(config)

		return false
	}

	certificate, fingerprint := oldDevice(t)

	for name, config := range map[string]xhttp.Config{
		"the system's roots": {},
		"Roots":              {Roots: x509.NewCertPool()},
		"an Identity":        {Identity: func() (*tls.Certificate, error) { return &certificate, nil }},
		"Cleartext":          {Cleartext: true},
		"Offline":            {Offline: true},
	} {
		config.MinTLS = xhttp.Obsolete

		if !panics(config) {
			t.Errorf("Obsolete with %s and no Pin: NewTransport did not panic", name)
		}
	}

	if panics(xhttp.Config{MinTLS: xhttp.Obsolete, Pin: pinned(t, "device.test", fingerprint)}) {
		t.Error("Obsolete with a Pin: NewTransport panicked")
	}
}
