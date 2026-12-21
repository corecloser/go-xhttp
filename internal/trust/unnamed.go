package trust

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
)

var errNoCertificate = errors.New("the server presented no certificate")

// vouched is the chains crypto/x509 finds from the first of presented, a
// peer's own certificate, to roots through the others: at this moment, for
// the usage of such a peer, and under no name. presented has one
// certificate at least, and roots is a pool: to x509, none is the system's.
func vouched(presented []*x509.Certificate, roots *x509.CertPool, peer Peer) ([][]*x509.Certificate, error) {
	between := x509.NewCertPool()

	for _, certificate := range presented[1:] {
		between.AddCert(certificate)
	}

	//nolint:wrapcheck // x509's error, which both callers wrap
	return presented[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: between,
		KeyUsages:     []x509.ExtKeyUsage{peer.usage()},
	})
}

// Unnamed holds the certificates a server presented, its own first, to
// roots and to no name: a chain to them through the others, the dates, the
// usage of a server, and last the keys of one such chain at least, to the
// key level of that number. What it returns is crypto/tls's error for a
// certificate it does not verify, with x509's in its chain; or weak, for a
// server the roots vouch for whose keys the level does not take. roots is a
// pool: to x509, none is the system's.
//
// It is for a tls.Config.VerifyConnection where crypto/tls itself verifies
// nothing of the server's certificate.
func Unnamed(presented []*x509.Certificate, roots *x509.CertPool, keys int, weak error) error {
	if len(presented) == 0 {
		return &tls.CertificateVerificationError{Err: errNoCertificate}
	}

	chains, err := vouched(presented, roots, Server)
	if err != nil {
		return &tls.CertificateVerificationError{UnverifiedCertificates: presented, Err: err}
	}

	return Held(keys, chains, weak)
}
