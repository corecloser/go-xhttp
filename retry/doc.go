// Package retry sends a request again when that is safe and may help.
// [NewTransport] wraps any http.RoundTripper, one from xhttp or not:
//
//	client := xhttp.NewClient(xhttp.Config{})
//	client.Transport = retry.NewTransport(client.Transport, retry.Options{Retries: 3})
//
// A transport from NewTransport keeps nothing between two requests and is
// safe for concurrent use, as the http.RoundTripper under it must be, and
// an [Options.Limited] given to it, which every request's goroutine calls.
//
// # What is sent again
//
// A request whose attempt failed, or was answered 408, 429, 500, 502, 503 or
// 504, when sending it twice does what sending it once does: its method is
// GET, HEAD, OPTIONS, TRACE, PUT or DELETE, the idempotent methods of RFC 9110
// section 9.2.2, or it carries an Idempotency-Key or X-Idempotency-Key header,
// whatever its value, as net/http reads it. Any other request is sent again
// only when nothing was done with it: when no connection could be made, or
// the TLS handshake of one was cut short ([xhttp.ErrHandshakeInterrupted]),
// since nothing was sent, and when it was answered 429, a POST as any
// other. RFC 6585 section 4 gives that status to a client that "has sent
// too many requests", and does not say that the request was left undone:
// that is how servers that limit a rate use it, turning a request away in
// place of acting on it, and this package takes a 429 so. A caller whose
// server may act on a request and answer 429 all the same leaves 429 out of
// [Options.Statuses]; no request is then sent again for one, a GET
// neither.
//
// A request with a body is sent again only if it has a GetBody, which
// http.NewRequest sets for a body in memory. One whose body is a stream is
// sent once. So is one that has a Trailer, whatever it declares: a caller
// sets trailers while the body is read, an http.RoundTripper may still be
// reading both after it has answered, and two attempts would have the one
// Trailer between them.
//
// A protocol that names the statuses worth another attempt, as OTLP over
// HTTP does, gives them in [Options.Statuses], and they stand in place of
// those six; one that sends with POST marks its requests as well:
//
//	options := retry.Options{Retries: 3, Statuses: []int{429, 502, 503, 504}}
//	client.Transport = retry.NewTransport(client.Transport, options)
//
//	req.Header["Idempotency-Key"] = nil
//
// The key says that the request may be sent twice, and one with no value
// puts no header on the wire: net/http reads it so too. The statuses say
// what may help, and never what is safe: a request that may not be sent
// twice is sent once, whatever its answer, but for a 429, taken for a
// request the server did not act on.
//
// A server that turns a request away for a rate in a way of its own, with
// a status that is an answer from any other server or a wait that is not a
// Retry-After, is told by [Options.Limited]: a function that says of an
// answer whether it is such a refusal, and how long the server asks to be
// left. It is asked of each answer a request could be sent again for, and
// one it reports is sent again for as a 429 is, whatever its status and its
// method: the caller that gives the function vouches that the server did
// not act on a request it answers so.
//
//	options := retry.Options{Retries: 3, MaxRetryAfter: time.Minute, Limited: limited}
//
// The same section of RFC 9110 ends: "A client SHOULD NOT automatically retry
// a failed automatic retry." With [Options.Retries] above one this package
// does, on purpose, as a backoff presumes; and net/http's own transport may
// already have sent a request twice under it, when a connection it reused
// turned out closed.
//
// # What is not
//
// A failure no further attempt changes: the request's context is done; the
// certificate is not trusted; xhttp refused the request (xhttp.ErrOffline,
// xhttp.ErrCleartext, and xhttp.ErrRedirect for a redirect that leaves
// https), the server refused the TLS handshake (xhttp.ErrHandshakeRefused),
// it is not the server a transport is pinned to (xhttp.ErrPinMismatch) or
// not one of its authority (xhttp.ErrAuthorityMismatch), it is known by a
// key the transport's level does not take (xhttp.ErrWeakKey), or it refused
// the client's certificate (xhttp.ErrIdentityRefused); the request has no
// URL or no header map, which an http.RoundTripper is owed. Every other
// error is taken for one that may
// pass, one of the request's own making included: net/http gives those no
// type to tell them by. A TLS handshake the connection ended
// (xhttp.ErrHandshakeInterrupted) is one: a network that failed ends in it,
// and so does a server that refuses without a word. So is a host that does not resolve: a machine that
// cannot reach its resolver for now can be told of any host that there is
// no such host, in the words it is told so of one that does not exist.
//
// # What comes back
//
// The last attempt's answer, as its transport gave it: the response whatever
// its status, a 503 included, or the error, unchanged. The transport never
// makes an error of a response; the status is the caller's to read, as with
// any http.RoundTripper. That holds whenever a request is not sent again:
// no retry is left, the server asks for too long a wait, the context is done
// or its deadline falls no later than the wait would end, the time of
// [Options.Within] would have passed by then, or the body cannot be read
// again after all.
//
// One case is an error of this package's making. A response that is to be
// retried is closed before the wait, and what the server had yet to send of
// it is not read; when the request's context is done by the end of that
// wait, cancelled during it or as it ends, there is no answer left to give
// and no attempt is made: the error is the context's. It wraps the attempt's
// error when the attempt had failed, and names the status when it had been
// answered.
//
// # Waiting
//
// The wait before a retry starts at [Options.Backoff] and doubles, up to
// [Options.MaxBackoff]. Each is drawn at random between three quarters of
// that and five quarters, or MaxBackoff when that is less, so that the
// clients a server turned away together do not come back together. No wait
// of the backoff's is longer than MaxBackoff.
//
// A Retry-After header, in seconds or as a date, is obeyed when it asks for
// longer: the wait is what it asks and up to a quarter more, at random and
// for the same reason, and [Options.MaxRetryAfter] at most. A server that
// asks for more than MaxRetryAfter is not asked again, and its response
// comes back. The wait [Options.Limited] says counts as a Retry-After
// does, the longer of the two when an answer has both. A wait that would
// not end before the context's deadline is not begun: a retry sent as its
// deadline falls is answered by the deadline.
//
// MaxRetryAfter is MaxBackoff unless it is named. The two are not one bound:
// the backoff is the client's guess, and Retry-After is the server's word.
// A client that tries often within a deadline, or that keeps what it could
// not send, names a short MaxBackoff and a MaxRetryAfter as long as it can
// wait:
//
//	retry.Options{Retries: 8, MaxBackoff: 8 * time.Second, MaxRetryAfter: time.Minute}
//
// [Options.Delay] gives that wait to a caller that sends again in its own
// time and not within one request: a queue emptied at intervals, which owes
// a server that turned one round away the same wait before the next. A
// deadline is that caller's to mind: Delay is given no context.
//
//	wait, ok := options.Delay(failures, resp)
//
// [After] is what a response asks for with Retry-After and nothing more, no
// backoff and no bound: for a caller that reports the wait, in an error for
// one, and leaves it to another to make.
//
// Retries bounds how often a request is sent again and MaxBackoff each
// wait, and neither bounds how long the whole takes: an attempt lasts for as
// long as the transport under this one lets it, and a server that takes a
// request and goes silent holds each attempt for that long. [Options.Within]
// is the time a request may be sent again in, counted from the start of its
// first attempt: a wait that would not end before that time has passed is
// not begun, and the answer in hand comes back. It is for retries meant for
// the failure that passes in a moment, a 502 or a connection reset:
//
//	retry.Options{Retries: 4, Within: 30 * time.Second}
//
// With it a 502 answered at once has its four retries, and an attempt that
// failed after a minute of silence is the last. Within ends nothing that
// has begun, neither an attempt nor a wait: the last attempt begins before
// the time has passed and lasts what its transport lets it, so a request
// takes less than Within and the time of one attempt. Nor is it a bound on
// the body of the answer, which the caller reads in its own time: a deadline
// on the request's context is one, and cuts all three.
//
// A retry is a log/slog record at the debug level, with the method, the host
// and the cause: the status, or the attempt's error. The package writes
// neither the path nor the query, and of an error net/http's client worded,
// a *url.Error that holds the whole URL, the record has the error inside.
// An error that another transport words with the URL in it is logged as that
// transport worded it.
package retry
