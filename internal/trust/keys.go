package trust

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
)

// The key levels, in the order of xhttp.KeyLevel.
const (
	strongestKeys = iota
	strongKeys
	anyKeys
)

// The least RSA modulus the level of strong keys takes.
const strongRSA = 3072

var errNoChain = errors.New("no chain of certificates vouches for it")

// KeyLevel reports whether there is a key level of that number.
func KeyLevel(level int) bool {
	return level >= strongestKeys && level <= anyKeys
}

// Held is nil when the key level of that number takes one of chains, each
// the peer's certificate first and what vouches for it after, up to a root;
// and when it takes none, weak with which certificate it did not take, and
// for what. A peer is as good as the best of the chains to it, as its own
// key is in each: a chain of lesser keys beside one that is taken vouches
// for nothing more.
//
// A level takes a chain whose every key it takes, the root's included, and
// the strictest only one whose certificates under the root are signed as
// that level has it. A peer known by its key alone is a chain of one.
func Held(level int, chains [][]*x509.Certificate, weak error) error {
	if level == anyKeys {
		return nil
	}

	refusal := fmt.Errorf("%w: %w", weak, errNoChain)

	for _, chain := range chains {
		if refusal = taken(level, chain, weak); refusal == nil {
			return nil
		}
	}

	return refusal
}

// taken is Held of one chain, at a level that is not the one of any key.
func taken(level int, chain []*x509.Certificate, weak error) error {
	if len(chain) == 0 {
		return fmt.Errorf("%w: %w", weak, errNoChain)
	}

	// The keys first: a certificate a lesser key signed is signed in that
	// key's way, and the key is what there is to say of the two.
	for _, certificate := range chain {
		if !takes(level, certificate.PublicKey) {
			return fmt.Errorf(
				"%w: the certificate of %q has %s",
				weak,
				certificate.Subject,
				keyed(certificate.PublicKey),
			)
		}
	}

	if level != strongestKeys {
		return nil
	}

	// All but the last, which is the root, or a peer known by its key: what
	// signed that one is not what it is trusted by. A key the level takes
	// signs in one of these two ways, or with a hash shorter than the curve
	// P-521 is given.
	for _, certificate := range chain[:len(chain)-1] {
		if signed := certificate.SignatureAlgorithm; signed != x509.MLDSA87 && signed != x509.ECDSAWithSHA512 {
			return fmt.Errorf("%w: the certificate of %q is signed with %s", weak, certificate.Subject, signed)
		}
	}

	return nil
}

// takes reports whether a level that is not the one of any key takes key, a
// certificate's as crypto/x509 reads one.
func takes(level int, key crypto.PublicKey) bool {
	strong := level == strongKeys

	switch key := key.(type) {
	case *mldsa.PublicKey:
		return strong || key.Parameters() == mldsa.MLDSA87()
	case *ecdsa.PublicKey:
		return key.Curve == elliptic.P521() || strong && key.Curve == elliptic.P384()
	case *rsa.PublicKey:
		return strong && key.N.BitLen() >= strongRSA
	default:
		return false
	}
}

// keyed says what kind of key a certificate has, for an error.
func keyed(key crypto.PublicKey) string {
	switch key := key.(type) {
	case *mldsa.PublicKey:
		return "a key of " + key.Parameters().String()
	case *ecdsa.PublicKey:
		return "a key on the curve " + key.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("an RSA key of %d bits", key.N.BitLen())
	case ed25519.PublicKey:
		return "an Ed25519 key"
	default:
		return fmt.Sprintf("a key of type %T", key)
	}
}
