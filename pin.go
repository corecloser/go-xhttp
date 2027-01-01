package xhttp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"go.farcloser.world/xhttp/internal/trust"
)

// Pin is a server trusted by the fingerprint of its certificate, or by its
// public key, and by nothing else: made by [NewPin] for the one, and by
// [NewKeyPin] for the other. A transport that has one ([Config.Pin])
// completes a TLS handshake only with a server that presents that very
// certificate, or a certificate of one of those keys, whoever signed it,
// whatever name it bears and whenever it expires, and that proves it holds
// the certificate's key, as every TLS handshake has a server do. Such a
// transport reaches no host but the pinned one, so that the holder of that
// key is never taken for another server. The zero Pin is none.
//
// A Pin is a value: two of them are compared with ==, and are equal when
// they are of the same server and the same fingerprint, or the same keys.
type Pin struct {
	host host
	// sum is the SHA-256 of the certificate, of a pin NewPin made.
	sum [sha256.Size]byte
	// keys is the SHA-256 of each public key, written as a certificate
	// holds one, of a pin NewKeyPin made: one after the other, each once, in
	// the order of their bytes. Empty for a pin NewPin made. A string and
	// no slice, which would make a Pin no value: not compared, and shared
	// between its copies.
	keys string
	set  bool
}

var (
	errNoFingerprint = errors.New("not the SHA-256 of a certificate in hexadecimal")
	errNoKey         = errors.New("a server is pinned to one public key at least")
	errHalfKey       = errors.New("not a whole public key")
	errNotOfACert    = errors.New("not a key of a type a TLS certificate has")
)

// A fingerprint as openssl prints it: a pair of digits for each byte, and a
// colon between two pairs.
const paired = sha256.Size*3 - 1

// NewPin returns the pin of server to the certificate whose SHA-256 is
// fingerprint.
//
// The server is written as a credential's host is ([NewCredential]): in
// ASCII, a name or an IPv4 address, or an IPv6 address in brackets, alone for
// the https port or followed by a colon and a port. The fingerprint is the
// SHA-256 of the certificate the server presents, in hexadecimal: 64 digits,
// or 32 pairs of them with a colon between two.
//
// Anything else is [ErrPin].
func NewPin(server, fingerprint string) (Pin, error) {
	parsed, err := parseHost(server)
	if err != nil {
		return Pin{}, fmt.Errorf("%w: host %q: %w", ErrPin, server, err)
	}

	digits := []byte(fingerprint)

	if len(fingerprint) == paired {
		digits = digits[:0]

		for at := range len(fingerprint) {
			switch {
			case at%3 != 2:
				digits = append(digits, fingerprint[at])
			case fingerprint[at] != ':':
				return Pin{}, fmt.Errorf("%w: fingerprint %q: %w", ErrPin, fingerprint, errNoFingerprint)
			}
		}
	}

	made := Pin{host: parsed, set: true}

	// The length first: Decode takes any even number of digits, and panics
	// on more than there is room for.
	if len(digits) != hex.EncodedLen(len(made.sum)) {
		return Pin{}, fmt.Errorf("%w: fingerprint %q: %w", ErrPin, fingerprint, errNoFingerprint)
	}

	if _, err = hex.Decode(made.sum[:], digits); err != nil {
		return Pin{}, fmt.Errorf("%w: fingerprint %q: %w", ErrPin, fingerprint, errNoFingerprint)
	}

	return made, nil
}

// UnverifiedFingerprint connects to server and returns the fingerprint of
// the certificate it presents, as [NewPin] takes one: the first meeting with
// a server that is to be pinned, a device with a certificate of its own
// making, which has no other.
//
// Nothing vouches for what it returns. Whoever answers at that address
// presented it, the device or anything on the way to it: it is to be
// compared with what the device says of itself by another way, on its own
// screen or its label, before it is pinned. A pin made of it unread trusts
// whoever answered that once.
//
// The server is written as for [NewPin], and anything else is [ErrPin]. The
// handshake is completed, so the server holds the key of what it presented;
// nothing else of the certificate is looked at, no request is sent and the
// connection is closed. It gives the server the name and the protocols a
// pinned transport does, offers what [Obsolete] does and takes no proxy, so
// that it reads what a pinned transport is presented, of every server one
// reaches but one: it has no certificate to present, and a server that asks
// for the client's before it ends the handshake, as TLS 1.2 has it, is not
// read. A handshake that fails is [ErrHandshakeRefused] or
// [ErrHandshakeInterrupted], as a transport's is. ctx bounds the whole of it, within the 30 seconds a transport gives a
// connection and the 10 it gives a handshake.
func UnverifiedFingerprint(ctx context.Context, server string) (string, error) {
	parsed, err := parseHost(server)
	if err != nil {
		return "", fmt.Errorf("%w: host %q: %w", ErrPin, server, err)
	}

	raw, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", parsed.String())
	if err != nil {
		return "", fmt.Errorf("reaching %s: %w", parsed, err)
	}

	defer raw.Close() //nolint:errcheck // nothing was sent that a failed close could lose

	// The name and the protocols a pinned transport gives the server, which
	// may choose what it presents by either: the name as it is written,
	// which parsed has in lower case.
	name, _, _ := splitHost(server)

	// #nosec G402 -- what is presented is returned for a human to verify, and nothing is sent over the connection
	offer := &tls.Config{InsecureSkipVerify: true, ServerName: name, NextProtos: []string{"h2", "http/1.1"}}
	trust.Level(offer, int(Obsolete))

	within, cancel := context.WithTimeoutCause(ctx, tlsHandshakeTimeout, errHandshakeTimeout)
	defer cancel()

	secured := tls.Client(raw, offer)
	if err = secured.HandshakeContext(within); err != nil {
		err = cutShort(overdue(within, err))

		// A handshake cut short by its context refused nothing.
		if within.Err() == nil && !ofTheNetwork(err) {
			err = fmt.Errorf("%w: %w", ErrHandshakeRefused, err)
		}

		return "", fmt.Errorf("reading the certificate of %s: %w", parsed, err)
	}

	// On the client's side the peer's certificates are never empty, and the
	// first is the server's own.
	sum := sha256.Sum256(secured.ConnectionState().PeerCertificates[0].Raw)

	return hex.EncodeToString(sum[:]), nil
}

// NewKeyPin returns the pin of server to its public key, in place of its
// certificate's fingerprint: a server that presents a certificate of any of
// keys is the pinned one, whatever else that certificate says. That is for
// a server known by a key alone, whose certificate is made anew around it,
// at each start for one: no two of those have the same fingerprint.
//
// The server is written as for [NewPin]. A key is of a type crypto/tls
// takes of a server's certificate: an *ecdsa.PublicKey, a *mldsa.PublicKey,
// an *rsa.PublicKey, an ed25519.PublicKey. A key to agree with, an
// *ecdh.PublicKey, is none of them: no certificate proves such a key. Nor
// is a *dsa.PublicKey, which crypto/x509 reads and crypto/tls refuses.
// Which of them a transport then takes is its [KeyLevel]'s to say. One key
// at least is needed, and several are for the time a server's key is being
// replaced: the one it has, and the one it will have, given to the
// transport ahead of the day.
// The keys are read here and not kept: one changed afterwards changes no
// pin. Their order does not count, nor a key given twice: two pins of one
// server and the same keys are equal.
//
// Anything else is [ErrPin].
func NewKeyPin(server string, keys ...crypto.PublicKey) (Pin, error) {
	parsed, err := parseHost(server)
	if err != nil {
		return Pin{}, fmt.Errorf("%w: host %q: %w", ErrPin, server, err)
	}

	if len(keys) == 0 {
		return Pin{}, fmt.Errorf("%w: %w", ErrPin, errNoKey)
	}

	sums := make([]string, 0, len(keys))

	for at, key := range keys {
		sum, err := keyed(key)
		if err != nil {
			return Pin{}, fmt.Errorf("%w: key %d of %d: %w", ErrPin, at+1, len(keys), err)
		}

		sums = append(sums, string(sum[:]))
	}

	// One writing for one set of keys.
	slices.Sort(sums)

	return Pin{host: parsed, keys: strings.Join(slices.Compact(sums), ""), set: true}, nil
}

// keyed is the SHA-256 of a public key as crypto/x509 writes one in a
// certificate, its SubjectPublicKeyInfo: one writing for one key, whichever
// certificate holds it.
func keyed(key crypto.PublicKey) (sum [sha256.Size]byte, err error) {
	// x509 writes more keys than it gives a certificate: an *ecdh.PublicKey
	// too, and one on a curve of NIST as the key that signs on it.
	//
	// crypto/x509 reads through what it is handed: a pointer to no key and a
	// curve with no point on it are refused here, and not left to that read.
	// It is a fault of the machine's, and not every Windows host lets a
	// program recover from one.
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		//nolint:staticcheck // SA1019: only the deprecated fields say that a key has no point
		if key == nil || key.X == nil || key.Y == nil {
			return sum, errHalfKey
		}
	case *mldsa.PublicKey:
		if key == nil {
			return sum, errHalfKey
		}
	case *rsa.PublicKey:
		if key == nil {
			return sum, errHalfKey
		}
	case ed25519.PublicKey:
	default:
		return sum, fmt.Errorf("%w: %T", errNotOfACert, key)
	}

	// What is left panics in words of its own: an ML-DSA key that no
	// function of crypto/mldsa made. A key is anything a caller has, and no
	// shape of one is to bring the program down.
	defer func() {
		if recover() != nil {
			err = errHalfKey
		}
	}()

	written, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return sum, err //nolint:wrapcheck // wrapped by both callers
	}

	// What x509 writes it does not always read: a key of no length, a point
	// off its curve. No certificate holds such a key, and no pin is of one.
	if _, err = x509.ParsePKIXPublicKey(written); err != nil {
		return sum, err //nolint:wrapcheck // wrapped by both callers
	}

	return sha256.Sum256(written), nil
}

// String is the host and the fingerprint, or the SHA-256 of each key as a
// certificate holds one: none of them is a secret.
func (p Pin) String() string {
	switch {
	case !p.set:
		return "no pin"
	case p.keys == "":
		return fmt.Sprintf("%s pinned to %x", p.host, p.sum)
	}

	var sums []string

	for sum := range slices.Chunk([]byte(p.keys), sha256.Size) {
		sums = append(sums, hex.EncodeToString(sum))
	}

	return fmt.Sprintf("%s pinned to the public key %s", p.host, strings.Join(sums, ", or "))
}

// verify is the tls.Config.VerifyConnection of a pinned transport, which
// crypto/tls calls for every handshake, a resumed one included. On the
// client's side the peer's certificates are never empty, and the first is
// the server's own.
func (p Pin) verify(state tls.ConnectionState) error {
	leaf := state.PeerCertificates[0]

	if p.keys == "" {
		if presented := sha256.Sum256(leaf.Raw); presented != p.sum {
			return fmt.Errorf("%w: %s is pinned to %x, and presented %x", ErrPinMismatch, p.host, p.sum, presented)
		}

		return nil
	}

	// The key as x509 read it, written again: what is compared is the key,
	// and not the bytes one certificate has for it.
	presented, err := keyed(leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: %s presented a certificate whose public key cannot be read: %w",
			ErrPinMismatch, p.host, err)
	}

	for sum := range slices.Chunk([]byte(p.keys), sha256.Size) {
		if [sha256.Size]byte(sum) == presented {
			return nil
		}
	}

	return fmt.Errorf("%w: %s, and it presented the public key %x", ErrPinMismatch, p, presented)
}
