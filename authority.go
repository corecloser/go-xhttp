package xhttp

import (
	"crypto/x509"
	"net/url"

	"go.farcloser.world/xhttp/internal/trust"
)

// Authority is the servers an authority of the program's own vouches for,
// each known by the URI its certificate bears and by no host name, made by
// [NewAuthority]. A transport that has one ([Config.Authority]) completes a
// TLS handshake only with a server whose certificate chains to the roots the
// authority has at that moment, is within its dates, is one for
// authenticating a server, and bears exactly one URI among its names, which
// the program accepts. That URI is one that reads back as the certificate
// writes it: a spelling that [url.URL] does not keep, an upper-case scheme,
// a "#" with nothing after it, a character it would escape, is refused, so
// that the program is never asked about a URI that is not, to the byte, the
// certificate's. The host of a request says where the server is and nothing
// of who it is: no name in the certificate is held to it.
// The zero Authority is none.
//
// A listener of the listen package holds its clients to an Authority as a
// transport holds its servers to one, and the two may share theirs: the
// second function is then asked about the URI of a client too.
//
// It has no field and no method of its own: what it is made of is this
// module's, shared with the listener that holds its clients to one.
type Authority trust.Authority

// NewAuthority returns the authority whose roots are what roots returns, and
// whose servers are the ones accepts returns no error for.
//
// roots is called at every TLS handshake, so roots that are replaced while
// the program runs are the ones consulted from then on. A nil pool vouches
// for no server: it is never the system's roots.
//
// accepts is called with the one URI of a certificate that has been
// verified, and can only refuse: a server it is not asked about was refused
// already. Its error is in the chain of [ErrAuthorityMismatch]. The URI is
// its own to keep. It is to compare the whole of it, as [url.URL.String]
// writes it: Path is the path once decoded, which URIs that differ in their
// escaping share, as they may a host and a path under another scheme, user
// or query. And it is asked before the server has shown that it holds the
// certificate's key, which the handshake has it do next: a function that
// keeps whom it was asked about keeps servers that proved nothing.
//
// Both are called by several goroutines at once, one for each connection
// being made, and are to be safe for that. NewAuthority panics when either
// is nil: an authority that accepts any of its servers says so, with a
// function that returns nil.
func NewAuthority(roots func() *x509.CertPool, accepts func(identity *url.URL) error) Authority {
	if roots == nil || accepts == nil {
		panic("xhttp: an Authority has roots and says which servers it accepts: neither function may be nil")
	}

	return Authority(trust.NewAuthority(roots, accepts))
}
