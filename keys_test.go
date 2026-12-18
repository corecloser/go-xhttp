package xhttp_test

// The contract of a key level, from xhttp's docs:
//   - the zero Config takes a server known by keys of ML-DSA-87 and of the
//     curve P-521 and by no other, the root's included, each certificate
//     under the root signed with ML-DSA-87 or with ECDSA and SHA-512;
//     LongKeys takes the curve P-384, RSA from 3072 bits and the smaller
//     ML-DSA as well, however signed; AnyKeys takes what crypto/x509
//     verifies;
//   - a server is as good as the best chain there is to it: one chain the
//     level takes is enough, beside any number it does not;
//   - under a Pin the server's own key is all that is held to the level,
//     and under an Authority a chain to the authority's roots;
//   - a server whose keys the level does not take fails the handshake with
//     ErrWeakKey, which names the certificate and what it has, and is no
//     ErrHandshakeRefused. It is the last thing a server is held to: one
//     the transport does not trust fails as that whatever its keys, under
//     an Authority by its chain, its URI or the program's word, which is
//     asked before the keys are looked at;
//   - a level there is none of panics when the transport is made.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xhttp"
)

// local is the certificate of a server at this host's own addresses, signed
// by itself and so its own root, with a key of the kind the zero Config
// takes: the one net/http/httptest gives a server is of RSA, 2048 bits.
func local(t *testing.T) tls.Certificate {
	t.Helper()

	made := certify(t, "a server on this host", key(t, "P-521"), nil, true, 0, func(template *x509.Certificate) {
		template.DNSNames = []string{"example.com"}
	})

	return tls.Certificate{Certificate: [][]byte{made.certificate.Raw}, PrivateKey: made.key, Leaf: made.certificate}
}

// startTLS starts server under TLS with a certificate of local's in place
// of httptest's own, which server.Certificate then returns.
func startTLS(t *testing.T, server *httptest.Server) {
	t.Helper()

	if server.TLS == nil {
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	server.TLS.Certificates = []tls.Certificate{local(t)}

	server.StartTLS()
}

// edwards is the name of a kind of key here, and of no signature of TLS.
const edwards = "Ed25519" //nolint:usestdlibvars // tls.Ed25519.String() says the same of another thing

// key makes a key of the kind named.
func key(t *testing.T, kind string) crypto.Signer {
	t.Helper()

	var (
		made crypto.Signer
		err  error
	)

	switch kind {
	case "P-521":
		made, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "P-384":
		made, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "P-256":
		made, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case edwards:
		_, made, err = ed25519.GenerateKey(rand.Reader)
	case "ML-DSA-87":
		made, err = mldsa.GenerateKey(mldsa.MLDSA87())
	case "ML-DSA-65":
		made, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML-DSA-44":
		made, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "RSA-3072":
		made, err = rsa.GenerateKey(rand.Reader, 3072)
	case "RSA-3071":
		made, err = rsa.GenerateKey(rand.Reader, 3071)
	case "RSA-2048":
		made, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		t.Fatalf("no key of the kind %q", kind)
	}

	if err != nil {
		t.Fatal(err)
	}

	return made
}

// link is one certificate of a chain: the kind of its key and, when it is
// not as the key above it signs by itself, how it is signed.
type link struct {
	key    string
	signed x509.SignatureAlgorithm
}

// signing is a certificate with its key, which signs those under it.
type signing struct {
	certificate *x509.Certificate
	key         crypto.Signer
}

// certify makes a certificate around key, named subject and signed by
// parent as signed says, or by key itself when there is no parent: an
// authority's, or a server's at this host's addresses when it is the last
// of its chain. change, when there is one, is told it before it is signed.
func certify(
	t *testing.T, subject string, key crypto.Signer, parent *signing, last bool, signed x509.SignatureAlgorithm,
	change func(*x509.Certificate),
) *signing {
	t.Helper()

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: subject},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    signed,
	}

	if last {
		template.KeyUsage, template.IsCA = x509.KeyUsageDigitalSignature, parent == nil
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	}

	if change != nil {
		change(template)
	}

	issuer, signer := template, key
	if parent != nil {
		issuer, signer = parent.certificate, parent.key
	}

	encoded, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}

	return &signing{certificate: parsed, key: key}
}

// chained makes a chain of certificates, the root first and a server's
// last, each signed by the one before it. It returns what the server
// presents, its own and those between it and the root, and the pool of the
// root. change is told the server's certificate before it is signed.
func chained(t *testing.T, change func(*x509.Certificate), links ...link) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	var (
		above     *signing
		presented tls.Certificate
		roots     = x509.NewCertPool()
	)

	for at, link := range links {
		last := at == len(links)-1

		tell := change
		if !last {
			tell = nil
		}

		made := certify(
			t,
			"certificate "+strconv.Itoa(at)+" of a chain",
			key(t, link.key),
			above,
			last,
			link.signed,
			tell,
		)

		if at == 0 {
			roots.AddCert(made.certificate)
		}

		// The server's own first, then each one above it, and not the root.
		if last || at != 0 {
			presented.Certificate = append([][]byte{made.certificate.Raw}, presented.Certificate...)
		}

		if last {
			presented.PrivateKey, presented.Leaf = made.key, made.certificate
		}

		above = made
	}

	return presented, roots
}

// taking reports what a client of config gets of a server that presents
// certificate, over TLS 1.3.
func taking(t *testing.T, certificate tls.Certificate, config xhttp.Config) (int, error) {
	t.Helper()

	server := httptest.NewUnstartedServer(http.HandlerFunc(ok))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)

	return get(t.Context(), t, xhttp.NewClient(config), server.URL)
}

// weak reports an error that is ErrWeakKey and nothing else a transport
// names: no refused handshake, and no certificate that is not trusted.
func weak(err error) bool {
	return errors.Is(err, xhttp.ErrWeakKey) && !errors.Is(err, xhttp.ErrHandshakeRefused) && !notTrusted(err) &&
		!errors.Is(err, xhttp.ErrPinMismatch) && !errors.Is(err, xhttp.ErrAuthorityMismatch)
}

// everyKeyLevel is the levels there are, the strictest first.
func everyKeyLevel() []xhttp.KeyLevel {
	return []xhttp.KeyLevel{xhttp.StrongestKeys, xhttp.LongKeys, xhttp.AnyKeys}
}

// TestAServerIsHeldToTheKeyLevel: under roots, a server is reached by the
// levels that take every key of its chain, the root's included, and at the
// strictest how each certificate under the root is signed; any stricter
// level is ErrWeakKey, which says which certificate and what it has.
func TestAServerIsHeldToTheKeyLevel(t *testing.T) {
	t.Parallel()

	p521, p384, lattice := link{key: "P-521"}, link{key: "P-384"}, link{key: "ML-DSA-87"}

	for name, chain := range map[string]struct {
		links []link
		// from is the first level that takes it.
		from xhttp.KeyLevel
		// says is what the strictest level's refusal has in it.
		says string
	}{
		"P-521, root and server":                 {[]link{p521, p521}, xhttp.StrongestKeys, ""},
		"P-521, with one between":                {[]link{p521, p521, p521}, xhttp.StrongestKeys, ""},
		"ML-DSA-87, root and server":             {[]link{lattice, lattice}, xhttp.StrongestKeys, ""},
		"ML-DSA-87, with one between":            {[]link{lattice, lattice, lattice}, xhttp.StrongestKeys, ""},
		"a server of ML-DSA-87 under P-521":      {[]link{p521, lattice}, xhttp.StrongestKeys, ""},
		"a server of P-521 under ML-DSA-87":      {[]link{lattice, p521}, xhttp.StrongestKeys, ""},
		"a server that is its own root":          {[]link{p521}, xhttp.StrongestKeys, ""},
		"a root signed with SHA-256, by itself":  {[]link{{"P-521", x509.ECDSAWithSHA256}, p521}, xhttp.StrongestKeys, ""},
		"P-384, root and server":                 {[]link{p384, p384}, xhttp.LongKeys, `"CN=certificate 1 of a chain" has a key on the curve P-384`},
		"a server of P-384 under P-521":          {[]link{p521, p384}, xhttp.LongKeys, `"CN=certificate 1 of a chain" has a key on the curve P-384`},
		"a server of P-521 under P-384":          {[]link{p384, p521}, xhttp.LongKeys, `"CN=certificate 0 of a chain" has a key on the curve P-384`},
		"P-384 between two of P-521":             {[]link{p521, p384, p521}, xhttp.LongKeys, `"CN=certificate 1 of a chain" has a key on the curve P-384`},
		"RSA of 3072 bits":                       {[]link{{key: "RSA-3072"}, {key: "RSA-3072"}}, xhttp.LongKeys, "has an RSA key of 3072 bits"},
		"RSA of 3071 bits":                       {[]link{{key: "P-521"}, {key: "RSA-3071"}}, xhttp.AnyKeys, "has an RSA key of 3071 bits"},
		"ML-DSA-65":                              {[]link{{key: "ML-DSA-65"}, {key: "ML-DSA-65"}}, xhttp.LongKeys, "has a key of ML-DSA-65"},
		"ML-DSA-44":                              {[]link{{key: "ML-DSA-44"}, {key: "ML-DSA-44"}}, xhttp.LongKeys, "has a key of ML-DSA-44"},
		"a server of P-521 signed with SHA-384":  {[]link{p521, {"P-521", x509.ECDSAWithSHA384}}, xhttp.LongKeys, `"CN=certificate 1 of a chain" is signed with ECDSA-SHA384`},
		"a server of P-521 signed with SHA-256":  {[]link{p521, {"P-521", x509.ECDSAWithSHA256}}, xhttp.LongKeys, `"CN=certificate 1 of a chain" is signed with ECDSA-SHA256`},
		"one between, signed with SHA-384":       {[]link{p521, {"P-521", x509.ECDSAWithSHA384}, p521}, xhttp.LongKeys, `"CN=certificate 1 of a chain" is signed with ECDSA-SHA384`},
		"a server of P-256 under P-521":          {[]link{p521, {key: "P-256"}}, xhttp.AnyKeys, `"CN=certificate 1 of a chain" has a key on the curve P-256`},
		"a server of P-521 under P-256":          {[]link{{key: "P-256"}, p521}, xhttp.AnyKeys, `"CN=certificate 0 of a chain" has a key on the curve P-256`},
		"P-256 between two of P-521":             {[]link{p521, {key: "P-256"}, p521}, xhttp.AnyKeys, `"CN=certificate 1 of a chain" has a key on the curve P-256`},
		"a server of Ed25519 under P-521":        {[]link{p521, {key: edwards}}, xhttp.AnyKeys, "has an Ed25519 key"},
		"a server of P-521 under Ed25519":        {[]link{{key: edwards}, p521}, xhttp.AnyKeys, "has an Ed25519 key"},
		"a server of RSA of 2048 bits":           {[]link{p521, {key: "RSA-2048"}}, xhttp.AnyKeys, "has an RSA key of 2048 bits"},
		"a server of P-521 under RSA of 2048":    {[]link{{key: "RSA-2048"}, p521}, xhttp.AnyKeys, "has an RSA key of 2048 bits"},
		"a server of P-384 under RSA of 2048":    {[]link{{key: "RSA-2048"}, p384}, xhttp.AnyKeys, ""},
		"a server of RSA of 3072 bits, by P-256": {[]link{{key: "P-256"}, {key: "RSA-3072"}}, xhttp.AnyKeys, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			certificate, roots := chained(t, nil, chain.links...)

			for _, level := range everyKeyLevel() {
				status, err := taking(t, certificate, xhttp.Config{Roots: roots, Certificates: level})

				switch {
				case level >= chain.from && (err != nil || status != http.StatusOK):
					t.Errorf("level %d = %d, %v; want 200", level, status, err)
				case level < chain.from && !weak(err):
					t.Errorf("level %d = %d, %v; want ErrWeakKey alone", level, status, err)
				case level == xhttp.StrongestKeys && level < chain.from && !strings.Contains(err.Error(), chain.says):
					t.Errorf("level %d: %v; want it to say %s", level, err, chain.says)
				}
			}

			// A server the roots do not vouch for is that, whatever its keys.
			for _, level := range everyKeyLevel() {
				_, err := taking(t, certificate, xhttp.Config{Roots: x509.NewCertPool(), Certificates: level})
				if !notTrusted(err) || errors.Is(err, xhttp.ErrWeakKey) {
					t.Errorf("level %d, under other roots: %v; want a certificate that is not trusted", level, err)
				}
			}
		})
	}
}

// TestOneChainTheLevelTakesIsEnough: a server whose certificate chains to
// two roots, one of a key the level takes and one of a key it does not, is
// reached while the first is trusted, alone or beside the other, and is
// ErrWeakKey under the other alone.
func TestOneChainTheLevelTakesIsEnough(t *testing.T) {
	t.Parallel()

	strong := certify(t, "a root on P-521", key(t, "P-521"), nil, false, 0, nil)
	short := certify(t, "a root on P-256", key(t, "P-256"), nil, false, 0, nil)

	// One key between, vouched for by both roots.
	between := key(t, "P-521")
	underStrong := certify(t, "between", between, strong, false, 0, nil)
	underShort := certify(t, "between", between, short, false, 0, nil)

	server := certify(t, "a server", key(t, "P-521"), underStrong, true, 0, nil)

	// crypto/x509 gives the chains in the order the certificates between
	// are presented in: the one the level takes first, and last.
	presenting := func(between ...*signing) tls.Certificate {
		return tls.Certificate{
			Certificate: [][]byte{server.certificate.Raw, between[0].certificate.Raw, between[1].certificate.Raw},
			PrivateKey:  server.key,
			Leaf:        server.certificate,
		}
	}

	pool := func(roots ...*signing) *x509.CertPool {
		made := x509.NewCertPool()

		for _, root := range roots {
			made.AddCert(root.certificate)
		}

		return made
	}

	for name, trusted := range map[string]struct {
		roots *x509.CertPool
		from  xhttp.KeyLevel
	}{
		"the root on P-521":            {pool(strong), xhttp.StrongestKeys},
		"both, the one on P-521 first": {pool(strong, short), xhttp.StrongestKeys},
		"both, the one on P-256 first": {pool(short, strong), xhttp.StrongestKeys},
		"the root on P-256":            {pool(short), xhttp.AnyKeys},
	} {
		for order, presented := range map[string]tls.Certificate{
			"the lesser chain presented first": presenting(underShort, underStrong),
			"the lesser chain presented last":  presenting(underStrong, underShort),
		} {
			for _, level := range everyKeyLevel() {
				status, err := taking(t, presented, xhttp.Config{Roots: trusted.roots, Certificates: level})

				switch {
				case level >= trusted.from && (err != nil || status != http.StatusOK):
					t.Errorf("%s, %s, level %d = %d, %v; want 200", name, order, level, status, err)
				case level < trusted.from && !weak(err):
					t.Errorf("%s, %s, level %d = %d, %v; want ErrWeakKey alone", name, order, level, status, err)
				}
			}
		}
	}
}

// TestAPinnedServerIsHeldByItsOwnKey: under a Pin the server's key is all
// that the level looks at, however its certificate is signed and whoever
// signed it; a server that is not the pinned one is that, whatever its key.
func TestAPinnedServerIsHeldByItsOwnKey(t *testing.T) {
	t.Parallel()

	for name, device := range map[string]struct {
		links []link
		from  xhttp.KeyLevel
	}{
		"P-521":                          {[]link{{key: "P-521"}}, xhttp.StrongestKeys},
		"P-521, signed with SHA-256":     {[]link{{"P-521", x509.ECDSAWithSHA256}}, xhttp.StrongestKeys},
		"ML-DSA-87":                      {[]link{{key: "ML-DSA-87"}}, xhttp.StrongestKeys},
		"P-521, under two keys on P-256": {[]link{{key: "P-256"}, {key: "P-256"}, {key: "P-521"}}, xhttp.StrongestKeys},
		"P-521, signed with SHA-256 by one presented": {
			[]link{{key: "P-521"}, {key: "P-521"}, {"P-521", x509.ECDSAWithSHA256}}, xhttp.StrongestKeys,
		},
		"P-384":                           {[]link{{key: "P-384"}}, xhttp.LongKeys},
		"ML-DSA-65":                       {[]link{{key: "ML-DSA-65"}}, xhttp.LongKeys},
		"P-256":                           {[]link{{key: "P-256"}}, xhttp.AnyKeys},
		"P-256, signed by a key on P-521": {[]link{{key: "P-521"}, {key: "P-256"}}, xhttp.AnyKeys},
		edwards:                           {[]link{{key: edwards}}, xhttp.AnyKeys},
		"RSA of 2048 bits":                {[]link{{key: "RSA-2048"}}, xhttp.AnyKeys},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			certificate, _ := chained(t, nil, device.links...)
			other, _ := chained(t, nil, link{key: "P-521"})

			started := httptest.NewUnstartedServer(http.HandlerFunc(ok))
			started.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}
			started.StartTLS()
			t.Cleanup(started.Close)

			host := strings.TrimPrefix(started.URL, "https://")

			for kind, pin := range map[string]xhttp.Pin{
				"its fingerprint": pinned(t, host, fingerprinted(certificate)),
				"its key":         keyed(t, host, certificate.Leaf.PublicKey),
			} {
				for _, level := range everyKeyLevel() {
					status, err := get(t.Context(), t,
						xhttp.NewClient(xhttp.Config{Pin: pin, Certificates: level}), started.URL)

					switch {
					case level >= device.from && (err != nil || status != http.StatusOK):
						t.Errorf("pinned by %s, level %d = %d, %v; want 200", kind, level, status, err)
					case level < device.from && !weak(err):
						t.Errorf("pinned by %s, level %d = %d, %v; want ErrWeakKey alone", kind, level, status, err)
					}
				}
			}

			for _, level := range everyKeyLevel() {
				_, err := get(t.Context(), t, xhttp.NewClient(xhttp.Config{
					Pin: pinned(t, host, fingerprinted(other)), Certificates: level,
				}), started.URL)
				if !errors.Is(err, xhttp.ErrPinMismatch) || errors.Is(err, xhttp.ErrWeakKey) {
					t.Errorf("level %d, pinned to another certificate: %v; want ErrPinMismatch alone", level, err)
				}
			}
		})
	}
}

// TestAServerOfTheAuthorityIsHeldToTheKeyLevel: under an Authority the keys
// of a chain to the authority's roots are held to the level, the root's
// included; a server that is not of the authority is that, whatever its
// keys.
func TestAServerOfTheAuthorityIsHeldToTheKeyLevel(t *testing.T) {
	t.Parallel()

	bearing := func(template *x509.Certificate) { template.URIs = named(t, billing) }

	for name, chain := range map[string]struct {
		links []link
		from  xhttp.KeyLevel
	}{
		"P-521":                         {[]link{{key: "P-521"}, {key: "P-521"}}, xhttp.StrongestKeys},
		"ML-DSA-87":                     {[]link{{key: "ML-DSA-87"}, {key: "ML-DSA-87"}}, xhttp.StrongestKeys},
		"a server of P-384":             {[]link{{key: "P-521"}, {key: "P-384"}}, xhttp.LongKeys},
		"a root of P-384":               {[]link{{key: "P-384"}, {key: "P-521"}}, xhttp.LongKeys},
		"a server signed with SHA-384":  {[]link{{key: "P-521"}, {"P-521", x509.ECDSAWithSHA384}}, xhttp.LongKeys},
		"a server of P-256":             {[]link{{key: "P-521"}, {key: "P-256"}}, xhttp.AnyKeys},
		"a root of P-256":               {[]link{{key: "P-256"}, {key: "P-521"}}, xhttp.AnyKeys},
		"P-256 between, under the root": {[]link{{key: "P-521"}, {key: "P-256"}, {key: "P-521"}}, xhttp.AnyKeys},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			certificate, roots := chained(t, bearing, chain.links...)
			_, others := chained(t, bearing, link{key: "P-521"}, link{key: "P-521"})

			for _, level := range everyKeyLevel() {
				status, err := taking(
					t,
					certificate,
					xhttp.Config{Authority: under(roots, anyone), Certificates: level},
				)

				switch {
				case level >= chain.from && (err != nil || status != http.StatusOK):
					t.Errorf("level %d = %d, %v; want 200", level, status, err)
				case level < chain.from && !weak(err):
					t.Errorf("level %d = %d, %v; want ErrWeakKey alone", level, status, err)
				}

				_, err = taking(t, certificate, xhttp.Config{Authority: under(others, anyone), Certificates: level})
				if !mismatched(err) || errors.Is(err, xhttp.ErrWeakKey) {
					t.Errorf("level %d, under another authority: %v; want ErrAuthorityMismatch alone", level, err)
				}
			}
		})
	}
}

// TestTheKeysAreTheLastAServerOfAnAuthorityIsHeldTo: a server that chains
// to the authority's roots on a key the level does not take is
// ErrAuthorityMismatch, and no ErrWeakKey, when it is not of the authority
// for another reason: a URI the program refuses, no URI, or two. The
// program is asked about the URI of a server the level then refuses.
func TestTheKeysAreTheLastAServerOfAnAuthorityIsHeldTo(t *testing.T) {
	t.Parallel()

	for name, lesser := range map[string][]link{
		"a server on P-256": {{key: "P-521"}, {key: "P-256"}},
		"a root on P-256":   {{key: "P-256"}, {key: "P-521"}},
	} {
		for bears, change := range map[string]func(*x509.Certificate){
			"a URI the program refuses": func(template *x509.Certificate) { template.URIs = named(t, billing) },
			"no URI":                    nil,
			"two URIs": func(template *x509.Certificate) {
				template.URIs = named(t, billing, "spiffe://example.org/another")
			},
		} {
			certificate, roots := chained(t, change, lesser...)

			var asked atomic.Int32

			authority := under(roots, func(*url.URL) error {
				asked.Add(1)

				return errNotBilling
			})

			_, err := taking(t, certificate, xhttp.Config{Authority: authority})
			if !mismatched(err) || errors.Is(err, xhttp.ErrWeakKey) {
				t.Errorf("%s, with %s: %v; want ErrAuthorityMismatch alone", name, bears, err)
			}

			if want := map[bool]int32{true: 1, false: 0}[bears == "a URI the program refuses"]; asked.Load() != want {
				t.Errorf("%s, with %s: the program was asked %d times, want %d", name, bears, asked.Load(), want)
			}
		}

		// Of the authority in every other way: its keys are what is left.
		certificate, roots := chained(
			t,
			func(template *x509.Certificate) { template.URIs = named(t, billing) },
			lesser...,
		)

		var asked atomic.Int32

		authority := under(roots, func(*url.URL) error {
			asked.Add(1)

			return nil
		})

		if _, err := taking(t, certificate, xhttp.Config{Authority: authority}); !weak(err) || asked.Load() != 1 {
			t.Errorf("%s, of the authority: %v, and the program was asked %d times; want ErrWeakKey alone, and once",
				name, err, asked.Load())
		}
	}
}

// TestAProxyOverHTTPSIsHeldToTheKeyLevel: the level is of every connection a
// transport makes, the one to an https proxy included.
func TestAProxyOverHTTPSIsHeldToTheKeyLevel(t *testing.T) {
	t.Parallel()

	var reached atomic.Int32

	// With httptest's own certificate, of RSA and 2048 bits.
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)

		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)

	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())

	address, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}

	through := func(level xhttp.KeyLevel) error {
		_, err := get(t.Context(), t, xhttp.NewClient(xhttp.Config{
			TLS: xhttp.Legacy, Roots: roots, Certificates: level, Proxy: http.ProxyURL(address),
		}), "https://server.test/")

		return err
	}

	for _, level := range everyKeyLevel()[:2] {
		if err := through(level); !weak(err) || reached.Load() != 0 {
			t.Errorf(
				"level %d: %v, and the proxy heard %d requests; want ErrWeakKey alone, and none",
				level,
				err,
				reached.Load(),
			)
		}
	}

	// The proxy's own answer, which is no tunnel.
	if err := through(xhttp.AnyKeys); err == nil || errors.Is(err, xhttp.ErrWeakKey) || reached.Load() != 1 {
		t.Errorf("AnyKeys: %v, and the proxy heard %d requests; want its refusal, and one", err, reached.Load())
	}
}

// TestUnknownKeyLevelPanics: a level there is none of panics when the
// transport is made, whatever the transport trusts a server by.
func TestUnknownKeyLevelPanics(t *testing.T) {
	t.Parallel()

	certificate, roots := chained(t, nil, link{key: "P-521"})

	panics := func(config xhttp.Config) (panicked bool) {
		defer func() { panicked = recover() != nil }()

		xhttp.NewClient(config)

		return false
	}

	for name, config := range map[string]xhttp.Config{
		"under roots":        {},
		"under a Pin":        {Pin: pinned(t, "device.test", fingerprinted(certificate))},
		"under an Authority": {Authority: under(roots, anyone)},
		"with an Identity":   {Identity: func() (*tls.Certificate, error) { return &certificate, nil }},
	} {
		for _, level := range []xhttp.KeyLevel{-1, xhttp.AnyKeys + 1} {
			config.Certificates = level

			if !panics(config) {
				t.Errorf("%s, level %d: no panic", name, level)
			}
		}

		for _, level := range everyKeyLevel() {
			config.Certificates = level

			if panics(config) {
				t.Errorf("%s, level %d: a panic", name, level)
			}
		}
	}
}
