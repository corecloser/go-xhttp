package trust_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"go.farcloser.world/xhttp/internal/trust"
)

var errWeak = errors.New("a key the level does not take")

// TestNoCertificateIsNoServerOfTheRoots: a server that presented nothing is
// refused as one crypto/tls does not verify, at any key level, and is not
// read for a certificate it does not have.
func TestNoCertificateIsNoServerOfTheRoots(t *testing.T) {
	t.Parallel()

	for level := range 3 {
		err := trust.Unnamed(nil, x509.NewCertPool(), level, errWeak)

		if _, is := errors.AsType[*tls.CertificateVerificationError](err); !is || errors.Is(err, errWeak) {
			t.Errorf(
				"at the key level %d: %v, want crypto/tls's error for a certificate it does not verify",
				level,
				err,
			)
		}
	}
}
