package xhttp_test

// The contract of a pin of a server's public key, from xhttp's docs, and
// from crypto/x509's for what a certificate's key is
// (https://pkg.go.dev/crypto/x509#Certificate, PublicKey, and
// https://pkg.go.dev/crypto/x509#MarshalPKIXPublicKey):
//   - a Pin is made by NewKeyPin from a host, written as NewPin's is, and
//     one public key or several, each of a type x509 gives a certificate's.
//     No key, a key that is nil, one of another type and one no certificate
//     can hold are ErrPin, which names the key by its place. So is a key to
//     agree with, an *ecdh.PublicKey, which MarshalPKIXPublicKey writes and
//     no certificate holds;
//   - what a Pin shows of a key is the SHA-256 of its SubjectPublicKeyInfo,
//     the bytes a certificate holds it in (RFC 5280, 4.1.2.7), which
//     `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der |
//     openssl dgst -sha256` prints for a certificate;
//   - a transport that has such a Pin completes a handshake exactly when the
//     first certificate the server presents holds one of those keys,
//     whatever else it says: two certificates around one key are one
//     server's. Another key is ErrPinMismatch, which holds what was
//     presented, and comes before anything of the request is sent;
//   - a server that presents a certificate of a pinned key and does not
//     hold that key completes no handshake: ErrHandshakeRefused, as under
//     any pin;
//   - a key that changes after NewKeyPin has returned changes no pin;
//   - everything else is a pin's: no other host, no roots beside it, and an
//     Identity with it.

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

// keys makes one key of each kind a certificate of a TLS server holds.
func keys(t *testing.T) map[string]crypto.Signer {
	t.Helper()

	curve, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	factored, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	lattice, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}

	return map[string]crypto.Signer{
		"an ECDSA key": curve, "an ML-DSA key": lattice, "an Ed25519 key": edwards, "an RSA key": factored,
	}
}

// one makes a key, of the kind that is quickest to make.
func one(t *testing.T) crypto.Signer {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// around makes a certificate that holds key's public key, as a server makes
// one at each start: signed by that key, or by signer when there is one,
// with no name a client could match and dates that are past. No two are the
// same certificate.
func around(t *testing.T, key, signer crypto.Signer) tls.Certificate {
	t.Helper()

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "a server known by its key"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}

	if signer == nil {
		signer = key
	}

	encoded, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key, Leaf: leaf}
}

// written is the SHA-256, in hexadecimal, of a public key as certificate
// holds it.
func written(certificate tls.Certificate) string {
	sum := sha256.Sum256(certificate.Leaf.RawSubjectPublicKeyInfo)

	return hex.EncodeToString(sum[:])
}

// fingerprinted is the SHA-256 of a certificate, in hexadecimal.
func fingerprinted(certificate tls.Certificate) string {
	sum := sha256.Sum256(certificate.Certificate[0])

	return hex.EncodeToString(sum[:])
}

// point is a key of P-256 whose point has those coordinates, either of
// which may be missing: what a program that writes them itself can make.
func point(x, y *big.Int) *ecdsa.PublicKey {
	key := &ecdsa.PublicKey{Curve: elliptic.P256()}

	key.X = x //nolint:staticcheck // SA1019: only the deprecated fields make a key that is not whole
	key.Y = y //nolint:staticcheck // SA1019: only the deprecated fields make a key that is not whole

	return key
}

// keyed is NewKeyPin for arguments the test knows to be good.
func keyed(t *testing.T, server string, keys ...crypto.PublicKey) xhttp.Pin {
	t.Helper()

	pin, err := xhttp.NewKeyPin(server, keys...)
	if err != nil {
		t.Fatal(err)
	}

	return pin
}

// TestNewKeyPin: a host and one key or several make a pin, which shows each
// key as a certificate of that key holds it; anything else is ErrPin.
func TestNewKeyPin(t *testing.T) {
	t.Parallel()

	shown := map[string]bool{}

	for kind, key := range keys(t) {
		of := written(around(t, key, nil))
		shown[of] = true

		if pin := keyed(
			t,
			"device.test",
			key.Public(),
		); pin.String() != "device.test:443 pinned to the public key "+of {
			t.Errorf("a pin of %s is %q, want its host and %s", kind, pin, of)
		}
	}

	current, next := one(t), one(t)

	several := keyed(t, "[::1]:8443", current.Public(), next.Public())

	// In the order of what is shown, which is no one's order of giving.
	first, second := written(around(t, current, nil)), written(around(t, next, nil))
	if second < first {
		first, second = second, first
	}

	if want := "[::1]:8443 pinned to the public key " + first + ", or " + second; several.String() != want {
		t.Errorf("a pin of two keys is %q, want %q", several, want)
	}

	if len(shown) != len(keys(t)) {
		t.Errorf("keys that differ are shown alike: %v", shown)
	}

	good := one(t).Public()

	// Keys that are not whole, and one that is no key.
	half, otherHalf := point(big.NewInt(1), nil), point(nil, big.NewInt(1))
	astray := point(big.NewInt(1), big.NewInt(1))

	// Keys to agree with, which x509 writes and gives no certificate: one
	// it reads back as such, and one it reads back as a key that signs.
	montgomery, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	weierstrass, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for name, given := range map[string]struct {
		server string
		keys   []crypto.PublicKey
	}{
		"no host":                          {"", []crypto.PublicKey{good}},
		"a URL for a host":                 {"https://device.test", []crypto.PublicKey{good}},
		"a port that is no number":         {"device.test:https", []crypto.PublicKey{good}},
		"an IPv6 address with no bracket":  {"::1", []crypto.PublicKey{good}},
		"no key":                           {"device.test", nil},
		"a key that is nil":                {"device.test", []crypto.PublicKey{nil}},
		"a pointer to no key":              {"device.test", []crypto.PublicKey{(*ecdsa.PublicKey)(nil)}},
		"a pointer to no key of RSA":       {"device.test", []crypto.PublicKey{(*rsa.PublicKey)(nil)}},
		"a pointer to no key to agree":     {"device.test", []crypto.PublicKey{(*ecdh.PublicKey)(nil)}},
		"a pointer to no key of ML-DSA":    {"device.test", []crypto.PublicKey{(*mldsa.PublicKey)(nil)}},
		"a key of ML-DSA that none made":   {"device.test", []crypto.PublicKey{&mldsa.PublicKey{}}},
		"a key that is not a pointer":      {"device.test", []crypto.PublicKey{*good.(*ecdsa.PublicKey)}},
		"a private key":                    {"device.test", []crypto.PublicKey{one(t)}},
		"a key of no curve":                {"device.test", []crypto.PublicKey{&ecdsa.PublicKey{}}},
		"a curve and no point":             {"device.test", []crypto.PublicKey{&ecdsa.PublicKey{Curve: elliptic.P256()}}},
		"a curve and half a point":         {"device.test", []crypto.PublicKey{half}},
		"a curve and the other half":       {"device.test", []crypto.PublicKey{otherHalf}},
		"a point that is not on its curve": {"device.test", []crypto.PublicKey{astray}},
		"a key to agree with, of no curve": {"device.test", []crypto.PublicKey{&ecdh.PublicKey{}}},
		"a key to agree with, of X25519":   {"device.test", []crypto.PublicKey{montgomery.PublicKey()}},
		"a key to agree with, of P-256":    {"device.test", []crypto.PublicKey{weierstrass.PublicKey()}},
		"a good key and one to agree with": {"device.test", []crypto.PublicKey{good, montgomery.PublicKey()}},
		"a key of no modulus":              {"device.test", []crypto.PublicKey{&rsa.PublicKey{}}},
		"an Ed25519 key of no length":      {"device.test", []crypto.PublicKey{ed25519.PublicKey(nil)}},
		"an Ed25519 key of two bytes":      {"device.test", []crypto.PublicKey{ed25519.PublicKey{1, 2}}},
		"a fingerprint for a key":          {"device.test", []crypto.PublicKey{strings.Repeat("ab", sha256.Size)}},
		"a good key and one that is nil":   {"device.test", []crypto.PublicKey{good, nil}},
		"a key that is nil and a good":     {"device.test", []crypto.PublicKey{nil, good}},
	} {
		pin, refused := xhttp.NewKeyPin(given.server, given.keys...)
		if !errors.Is(refused, xhttp.ErrPin) || pin.String() != "no pin" {
			t.Errorf("%s: %v, %v; want no pin and ErrPin", name, pin, refused)
		}
	}

	// The error says which of several keys it is about.
	_, err = xhttp.NewKeyPin("device.test", good, good, nil)
	if err == nil || !strings.Contains(err.Error(), "key 3 of 3") {
		t.Errorf("a third key that is nil: %v, want the error to name key 3 of 3", err)
	}
}

// TestAPinIsAValue: two pins are compared with ==. They are equal when they
// are of one server and the same keys, in whatever order and however many
// times each was given, and not otherwise; the zero Pin is the one that is
// none; and a pin of a key is no pin of a fingerprint.
func TestAPinIsAValue(t *testing.T) {
	t.Parallel()

	current, next := one(t).Public(), one(t).Public()

	both := keyed(t, "device.test", current, next)

	for name, same := range map[string]xhttp.Pin{
		"the same keys":                keyed(t, "device.test", current, next),
		"the keys the other way round": keyed(t, "device.test", next, current),
		"a key given twice":            keyed(t, "device.test", next, current, next, next),
		"the host with its port":       keyed(t, "device.test:443", current, next),
	} {
		if same != both || same.String() != both.String() {
			t.Errorf("%s: %v, which is not %v", name, same, both)
		}
	}

	for name, other := range map[string]xhttp.Pin{
		"one of the two keys":      keyed(t, "device.test", current),
		"the other of the two":     keyed(t, "device.test", next),
		"a third key with them":    keyed(t, "device.test", current, next, one(t).Public()),
		"another host":             keyed(t, "other.test", current, next),
		"another port":             keyed(t, "device.test:8443", current, next),
		"a pin of a fingerprint":   pinned(t, "device.test", strings.Repeat("ab", sha256.Size)),
		"the zero Pin":             {},
		"the pin of a call failed": func() xhttp.Pin { pin, _ := xhttp.NewKeyPin("device.test"); return pin }(),
	} {
		if other == both {
			t.Errorf("%s is equal to a pin of two keys: %v", name, other)
		}
	}

	if none, _ := xhttp.NewKeyPin("device.test", nil); none != (xhttp.Pin{}) {
		t.Errorf("what NewKeyPin returns with an error is %v, want the zero Pin", none)
	}

	fingerprint := strings.Repeat("ab", sha256.Size)

	if pinned(t, "device.test", fingerprint) != pinned(t, "DEVICE.test:443", asOpenSSLPrints(fingerprint)) {
		t.Error("two pins of one server and one fingerprint are not equal")
	}
}

// TestAServerIsPinnedByItsKeyWhateverItsCertificate: two certificates around
// one key are two certificates, and one server to a transport that has a
// pin of that key: over both protocols, for each kind of key, self-signed,
// with no name and out of their dates. A pin of the first certificate's
// fingerprint is not a pin of the second. A key is held to the transport's
// level as well: the zero Config takes the ECDSA one, on P-521, and the
// ML-DSA-87 one, and the two others are ErrWeakKey without AnyKeys.
func TestAServerIsPinnedByItsKeyWhateverItsCertificate(t *testing.T) {
	t.Parallel()

	loose := func(pin xhttp.Pin) *http.Client {
		return xhttp.NewClient(xhttp.Config{Pin: pin, MinKeys: xhttp.AnyKeys})
	}

	for kind, key := range keys(t) {
		strongest := kind == "an ECDSA key" || kind == "an ML-DSA key"

		first, second := around(t, key, nil), around(t, key, nil)

		if fingerprinted(first) == fingerprinted(second) {
			t.Fatalf("%s: two certificates around one key have one fingerprint", kind)
		}

		for _, major := range []int{1, 2} {
			for at, certificate := range []tls.Certificate{first, second} {
				server := presenting(t, certificate, major, func(_ http.ResponseWriter, r *http.Request) {
					if r.ProtoMajor != major {
						t.Errorf("a request came over HTTP/%d, want HTTP/%d", r.ProtoMajor, major)
					}
				})

				if _, err := get(t.Context(), t, xhttp.NewClient(xhttp.Config{}), "https://"+server); !notTrusted(err) {
					t.Fatalf("%s, HTTP/%d, with no pin: %v, want a certificate that is not trusted", kind, major, err)
				}

				status, err := get(t.Context(), t, loose(keyed(t, server, key.Public())), "https://"+server)
				if err != nil || status != http.StatusOK {
					t.Errorf("%s, HTTP/%d, certificate %d around the pinned key: %d, %v; want 200",
						kind, major, at+1, status, err)
				}

				status, err = through(t, keyed(t, server, key.Public()), "https://"+server)

				switch {
				case strongest && (err != nil || status != http.StatusOK):
					t.Errorf("%s, HTTP/%d, at the zero level: %d, %v; want 200", kind, major, status, err)
				case !strongest && (!errors.Is(err, xhttp.ErrWeakKey) || errors.Is(err, xhttp.ErrHandshakeRefused)):
					t.Errorf("%s, HTTP/%d, at the zero level: %d, %v; want ErrWeakKey alone", kind, major, status, err)
				}

				_, err = get(t.Context(), t, loose(pinned(t, server, fingerprinted(first))), "https://"+server)
				if refused := errors.Is(err, xhttp.ErrPinMismatch); refused != (at == 1) {
					t.Errorf("%s, HTTP/%d, certificate %d under the fingerprint of the first: %v",
						kind, major, at+1, err)
				}
			}
		}
	}
}

// TestAnyOfThePinnedKeysIsTheServer: a server of either of two pinned keys
// is the pinned one. A server of a third key is ErrPinMismatch, with what it
// presented, and hears nothing of the request; so is one whose certificate
// a pinned key signed, which is no certificate of that key.
func TestAnyOfThePinnedKeysIsTheServer(t *testing.T) {
	t.Parallel()

	current, next, third := one(t), one(t), one(t)

	for _, major := range []int{1, 2} {
		var heard atomic.Int32

		count := func(http.ResponseWriter, *http.Request) { heard.Add(1) }

		for name, key := range map[string]crypto.Signer{"the first": current, "the second": next} {
			server := presenting(t, around(t, key, nil), major, count)

			status, err := through(t, keyed(t, server, current.Public(), next.Public()), "https://"+server)
			if err != nil || status != http.StatusOK {
				t.Errorf("HTTP/%d, a server of %s of two pinned keys: %d, %v; want 200", major, name, status, err)
			}

			// And each is pinned alone, in whichever place.
			status, err = through(t, keyed(t, server, key.Public()), "https://"+server)
			if err != nil || status != http.StatusOK {
				t.Errorf("HTTP/%d, a server of %s key, pinned alone: %d, %v; want 200", major, name, status, err)
			}
		}

		heard.Store(0)

		// Signed by a pinned key, whose own certificate comes behind it.
		signed := around(t, third, current)
		signed.Certificate = append(signed.Certificate, around(t, current, nil).Certificate...)

		for name, presented := range map[string]tls.Certificate{
			"a third key":                      around(t, third, nil),
			"a key whose certificate it signs": signed,
		} {
			server := presenting(t, presented, major, count)

			_, err := through(t, keyed(t, server, current.Public(), next.Public()), "https://"+server)

			switch {
			case !errors.Is(err, xhttp.ErrPinMismatch):
				t.Errorf("HTTP/%d, a server of %s: %v, want ErrPinMismatch", major, name, err)
			case errors.Is(err, xhttp.ErrHandshakeRefused), notTrusted(err):
				t.Errorf("HTTP/%d, a server of %s: %v is a refused handshake, or a certificate not trusted",
					major, name, err)
			case !strings.Contains(err.Error(), written(presented)) ||
				!strings.Contains(err.Error(), written(around(t, current, nil))) ||
				!strings.Contains(err.Error(), written(around(t, next, nil))):
				t.Errorf("HTTP/%d, a server of %s: %v holds no key pinned, or none presented", major, name, err)
			}
		}

		// One key pinned is not the other.
		server := presenting(t, around(t, current, nil), major, count)

		if _, err := through(
			t,
			keyed(t, server, next.Public()),
			"https://"+server,
		); !errors.Is(
			err,
			xhttp.ErrPinMismatch,
		) {
			t.Errorf(
				"HTTP/%d, a server of the first key under a pin of the second: %v, want ErrPinMismatch",
				major,
				err,
			)
		}

		if heard.Load() != 0 {
			t.Errorf("HTTP/%d: servers that are not the pinned one heard %d requests", major, heard.Load())
		}
	}
}

// TestACertificateOfThePinnedKeyWithoutTheKeyCompletesNoHandshake: a public
// key is public, and so is a certificate around it. A server that presents
// one and holds another key fails the handshake, in TLS 1.3 and in TLS 1.2,
// and hears nothing of the request; the error is the handshake's, not the
// pin's.
func TestACertificateOfThePinnedKeyWithoutTheKeyCompletesNoHandshake(t *testing.T) {
	t.Parallel()

	key := one(t)
	certificate := around(t, key, nil)

	// A certificate of the pinned key, and the key of another.
	keyless := tls.Certificate{Certificate: certificate.Certificate, Leaf: certificate.Leaf, PrivateKey: one(t)}

	for name, reached := range map[string]struct {
		version uint16
		level   xhttp.TLSLevel
	}{
		"TLS 1.3": {tls.VersionTLS13, xhttp.StrongestPostQuantum},
		"TLS 1.2": {tls.VersionTLS12, xhttp.AnyClassical},
	} {
		var heard atomic.Int32

		serving := func(presented tls.Certificate) string {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				heard.Add(1)
			}))
			server.TLS = &tls.Config{
				Certificates: []tls.Certificate{presented},
				MinVersion:   reached.version,
				MaxVersion:   reached.version,
			}
			server.StartTLS()
			t.Cleanup(server.Close)

			return strings.TrimPrefix(server.URL, "https://")
		}

		to := func(server string) (int, error) {
			client := xhttp.NewClient(xhttp.Config{Pin: keyed(t, server, key.Public()), MinTLS: reached.level})

			return get(t.Context(), t, client, "https://"+server)
		}

		_, err := to(serving(keyless))
		if !errors.Is(err, xhttp.ErrHandshakeRefused) || errors.Is(err, xhttp.ErrPinMismatch) || notTrusted(err) {
			t.Errorf("%s, a server without the key: %v, want ErrHandshakeRefused alone", name, err)
		}

		if heard.Load() != 0 {
			t.Errorf("%s: a server without the pinned key heard %d requests", name, heard.Load())
		}

		if status, err := to(serving(certificate)); err != nil || status != http.StatusOK {
			t.Errorf("%s, the server that holds the key: %d, %v; want 200", name, status, err)
		}
	}
}

// TestAKeyChangedAfterwardsChangesNoPin: the keys are read when the pin is
// made. A key the program writes over afterwards leaves the pin what it was.
func TestAKeyChangedAfterwardsChangesNoPin(t *testing.T) {
	t.Parallel()

	key, other := one(t), one(t)

	given := *key.Public().(*ecdsa.PublicKey)

	server := presenting(t, around(t, key, nil), 1, ok)
	impostor := presenting(t, around(t, other, nil), 1, ok)

	pin, onImpostor := keyed(t, server, &given), keyed(t, impostor, &given)
	before := pin.String()

	given = *other.Public().(*ecdsa.PublicKey)

	if pin.String() != before {
		t.Errorf("a pin whose key was written over shows %q, and showed %q", pin, before)
	}

	if status, err := through(t, pin, "https://"+server); err != nil || status != http.StatusOK {
		t.Errorf("the server of the key the pin was made of: %d, %v; want 200", status, err)
	}

	if _, err := through(t, onImpostor, "https://"+impostor); !errors.Is(err, xhttp.ErrPinMismatch) {
		t.Errorf("a server of the key written over the pin's: %v, want ErrPinMismatch", err)
	}
}

// TestAKeyPinIsAPin: what holds of a pin of a fingerprint holds of one of a
// key. It reaches no other host, excludes Roots, and goes with an Identity,
// under which a certificate of the client's that has ended is presented.
func TestAKeyPinIsAPin(t *testing.T) {
	t.Parallel()

	key := one(t)
	certificate := around(t, key, nil)

	authority, _ := vouching(t)
	ended, serial := client(t, authority, time.Now().Add(-24*time.Hour))

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].SerialNumber.String())
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	host := strings.TrimPrefix(server.URL, "https://")
	pin := keyed(t, host, key.Public())

	got, err := ask(t, xhttp.NewClient(xhttp.Config{Pin: pin, Identity: always(ended)}), server.URL)
	if err != nil || got.body != serial {
		t.Errorf("a server pinned by its key that asks for a certificate saw %q, %v; want %s", got.body, err, serial)
	}

	_, port, _ := strings.Cut(host, ":")

	for name, address := range map[string]string{
		"the pinned port under another name": "https://localhost:" + port + "/",
		"another host":                       "https://server.test/",
	} {
		body := &closing{Reader: strings.NewReader("content")}

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address, body)
		if err != nil {
			t.Fatal(err)
		}

		resp, err := xhttp.NewTransport(xhttp.Config{Pin: pin}).RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}

		if !errors.Is(err, xhttp.ErrPinMismatch) || !body.closed.Load() {
			t.Errorf("%s: %v, the body closed: %t; want ErrPinMismatch and closed", name, err, body.closed.Load())
		}
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("a pin of a key with Roots: NewTransport did not panic")
			}
		}()

		xhttp.NewTransport(xhttp.Config{Pin: pin, Roots: x509.NewCertPool()})
	}()
}
