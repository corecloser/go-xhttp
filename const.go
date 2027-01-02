package xhttp

// TLSLevel is what a transport's connections accept of TLS: which versions,
// and which key exchanges. The zero value is the strictest, and each one
// after it gives something up.
type TLSLevel int

const (
	// StrongestPostQuantum is TLS 1.3 with one key exchange and no other: the curve
	// P-384 together with ML-KEM-1024. A session it agreed is read only by
	// what breaks both, and it is the one exchange Go offers of which that
	// is said of two things that stand.
	StrongestPostQuantum TLSLevel = iota
	// AnyPostQuantum is TLS 1.3 with any post-quantum hybrid key exchange Go
	// offers, for a server that has no other: ML-KEM-768 together with
	// X25519 or with the curve P-256 as well, which is ML-KEM-768 and what
	// a curve of 256 bits is still worth. Go picks among them in an order
	// of its own, and X25519 comes first in it.
	AnyPostQuantum
	// StrongClassical is TLS 1.3 with, as well, an exchange on the curve P-384 or
	// P-521 alone, for a server that has no hybrid: what is agreed so is
	// read by a quantum computer, whenever there is one. No exchange on a
	// curve of 256 bits alone is in it.
	StrongClassical
	// AnyClassical is TLS as Go defaults it, 1.2 and the key exchanges Go offers
	// unasked included, for a server that has nothing better. Go has
	// exchanges it offers to nobody that does not ask, ML-KEM-1024 alone
	// among them: no level offers those.
	AnyClassical
	// Obsolete is AnyClassical and, as well, the RSA key exchange of TLS 1.2
	// with AES-GCM, which Go offers to nobody that does not ask for it: for
	// a device whose server has no other. Such a session has no forward
	// secrecy: whoever recorded it reads it the day they have the server's
	// key. And a server that picks that exchange proves that it holds its
	// key only as the handshake ends: a transport that has a
	// [Config.Identity] has shown its certificate by then, to a server that
	// presents the pinned certificate and does not hold its key as to the
	// pinned one. It is for a server known by a [Pin] and for no other:
	// [NewTransport] panics on a Config that names it without one.
	Obsolete
)

// KeyLevel is what a transport's connections accept of the keys a server
// is known by: the key of its certificate and, where a chain of
// certificates vouches for it, the key of each of them, the root's
// included. A server is as good as the best chain there is to it. The zero
// value is the strictest, and each one after it gives something up.
type KeyLevel int

const (
	// StrongestKeys is ML-DSA-87 and the curve P-521, the largest of each
	// kind crypto/x509 verifies, and no other key; and under the root
	// every certificate is signed with ML-DSA-87, or with ECDSA and
	// SHA-512. No public authority issues such a chain: it is for servers
	// under an authority of the program's own.
	StrongestKeys KeyLevel = iota
	// StrongKeys is, as well, the curve P-384, RSA from 3072 bits, and
	// ML-DSA-44 and ML-DSA-65, signed with whatever crypto/x509 verifies:
	// no curve of 256 bits, Ed25519 included, and no shorter RSA.
	StrongKeys
	// AnyKeys is any key crypto/x509 verifies, the curve P-256, Ed25519
	// and RSA of 2048 bits included: what most servers of the public web
	// have.
	AnyKeys
)
