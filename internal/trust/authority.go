// Package trust is what the two sides of a TLS connection have in common
// in this module: how a peer is held to an authority, the connection that
// ends with the certificates it was authenticated with, and what a TLS
// level is. A transport is one side, and a listener the other.
package trust

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"net/url"
)

// Authority is what xhttp.Authority is made of: where its documentation is.
// The zero one is none.
type Authority struct {
	roots   func() *x509.CertPool
	accepts func(identity *url.URL) error
}

// NewAuthority is the authority of those two functions, neither of them
// nil.
func NewAuthority(roots func() *x509.CertPool, accepts func(identity *url.URL) error) Authority {
	return Authority{roots: roots, accepts: accepts}
}

// Set reports whether a is an authority, and not the zero one.
func (a Authority) Set() bool {
	return a.roots != nil
}

// Peer is which side of a connection is held to an authority.
type Peer int

const (
	// Server is the peer of a transport.
	Server Peer = iota
	// Client is the peer of a listener.
	Client
)

func (p Peer) String() string {
	if p == Client {
		return "client"
	}

	return "server"
}

// usage is what the certificate of such a peer is for.
func (p Peer) usage() x509.ExtKeyUsage {
	if p == Client {
		return x509.ExtKeyUsageClientAuth
	}

	return x509.ExtKeyUsageServerAuth
}

// Verify holds the certificates a peer presented, its own first, to the
// authority: a chain to the roots of the moment through the others, the
// dates, the usage of such a peer, exactly one URI that reads back as it is
// written, the program's word on that URI, and last the keys of one such
// chain at least, to the key level of that number. What it returns wraps
// mismatch, with x509's error or the program's in its chain; or weak, for
// a peer that is of the authority and whose keys the level does not take.
//
// It is for a tls.Config.VerifyConnection where crypto/tls itself verifies
// nothing of the peer's certificate.
func (a Authority) Verify(presented []*x509.Certificate, peer Peer, mismatch error, keys int, weak error) error {
	if len(presented) == 0 {
		return fmt.Errorf("%w: the %s presented no certificate", mismatch, peer)
	}

	roots := a.roots()
	// To x509, no pool is the system's.
	if roots == nil {
		return fmt.Errorf("%w: the authority has no roots", mismatch)
	}

	leaf := presented[0]

	chains, err := vouched(presented, roots, peer)
	if err != nil {
		return fmt.Errorf("%w: %w", mismatch, err)
	}

	if len(leaf.URIs) != 1 {
		return fmt.Errorf("%w: the %s's certificate bears %d URIs, and is known by exactly one",
			mismatch, peer, len(leaf.URIs))
	}

	// What the program is asked about is what x509 read, and two spellings
	// may read alike.
	if written := spelled(leaf); len(written) != 1 || written[0] != leaf.URIs[0].String() {
		return fmt.Errorf(
			"%w: the %s's certificate writes its URI as %q, which does not read back as it is written",
			mismatch,
			peer,
			written,
		)
	}

	// A copy: the certificate's own is what a tls.ConnectionState shows.
	identity := *leaf.URIs[0]

	if err = a.accepts(&identity); err != nil {
		return fmt.Errorf("%w: %s: %w", mismatch, leaf.URIs[0], err)
	}

	// Last: a refusal for its keys is of a peer that is of the authority.
	return Held(keys, chains, weak)
}

// uniformResourceIdentifier is the tag of a URI among the names of a
// certificate (RFC 5280, 4.2.1.6).
const uniformResourceIdentifier = 6

// spelled is the URIs among a certificate's names as the certificate writes
// them, which x509 keeps only as it read them. x509 has read the extension
// already: one this could not read gives none, and is refused.
func spelled(leaf *x509.Certificate) []string {
	// The extension that holds those names.
	subjectAltName := asn1.ObjectIdentifier{2, 5, 29, 17}

	var written []string

	for _, extension := range leaf.Extensions {
		if !extension.Id.Equal(subjectAltName) {
			continue
		}

		var names asn1.RawValue

		if _, err := asn1.Unmarshal(extension.Value, &names); err != nil {
			return nil
		}

		for rest := names.Bytes; len(rest) != 0; {
			var (
				name asn1.RawValue
				err  error
			)

			if rest, err = asn1.Unmarshal(rest, &name); err != nil {
				return nil
			}

			if name.Class == asn1.ClassContextSpecific && name.Tag == uniformResourceIdentifier {
				written = append(written, string(name.Bytes))
			}
		}
	}

	return written
}

// Leaf is the certificate a peer is shown, the first of the chain, read when
// the program has not. A Leaf that is not that one is not taken for it:
// crypto/tls sends the chain, whatever Leaf says.
func Leaf(certificate *tls.Certificate) (*x509.Certificate, error) {
	if leaf := certificate.Leaf; leaf != nil && bytes.Equal(leaf.Raw, certificate.Certificate[0]) {
		return leaf, nil
	}

	return x509.ParseCertificate(certificate.Certificate[0]) //nolint:wrapcheck // wrapped by both callers
}

// The levels, in the order of xhttp.TLSLevel.
const (
	strongestPostQuantum = iota
	anyPostQuantum
	strongClassical
	anyClassical
	obsolete
)

// Level makes config accept what the level of that number does, and
// reports whether there is such a level.
func Level(config *tls.Config, level int) bool {
	// Each level has those of the one before: crypto/tls reads the list as a
	// set, and prefers among its members in an order of its own.
	exchanges := []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768, tls.SecP256r1MLKEM768,
		tls.CurveP384, tls.CurveP521,
	}

	switch level {
	case strongestPostQuantum:
		exchanges = exchanges[:1]
	case anyPostQuantum:
		exchanges = exchanges[:3]
	case strongClassical:
	case anyClassical:
		// Go's own, TLS 1.2 and the exchanges of 256 bits included.
		return true
	case obsolete:
		// A list given to crypto/tls is offered in place of its own, for TLS
		// 1.2 and below, so it is its own and the two: every suite it has
		// and does not call insecure is one it offers by default.
		for _, suite := range tls.CipherSuites() {
			config.CipherSuites = append(config.CipherSuites, suite.ID)
		}

		config.CipherSuites = append(config.CipherSuites,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384)

		return true
	default:
		return false
	}

	config.MinVersion, config.CurvePreferences = tls.VersionTLS13, exchanges

	return true
}
