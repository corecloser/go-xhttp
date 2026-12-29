// Package resume carries a download on from where its body failed.
// [NewTransport] wraps any http.RoundTripper, one from xhttp or not:
//
//	client := xhttp.NewClient(xhttp.Config{})
//	transport := retry.NewTransport(client.Transport, retry.Options{Retries: 3})
//	client.Transport = resume.NewTransport(transport, resume.Options{Retries: 5})
//
// The caller reads the response's body as it reads any. When a read fails
// before the body's end, a dropped connection or a server gone silent
// (xhttp.ErrStalled), the transport asks for the rest and the read goes on:
// the caller sees the content whole, or an error.
//
// A transport from NewTransport keeps nothing between two requests and is
// safe for concurrent use, as the http.RoundTripper under it must be. A
// body is read by one goroutine at a time, and may be closed from another
// while it is read, which ends the read.
//
// # What is carried on
//
// The response to a GET, answered 200, that names what it is with a strong
// validator of RFC 9110: an ETag that is not weak, or, when it has no ETag
// at all, a Last-Modified at least a second before its Date (section
// 8.8.2.2). The request has the URL and the header map an
// http.RoundTripper is owed, and no body, no Range and no If-Range of its
// own, and the response declares no trailer and does not say Accept-Ranges:
// none.
//
// Any other response is the base's, body included, untouched: nothing of
// this package is between the caller and it.
//
// So is a response net/http has uncompressed: the bytes read are then not
// the bytes a range counts. net/http asks for gzip on its own for a request
// that names no Accept-Encoding, and a server that obliges is not resumed.
// A caller that wants such a server's content carried on asks for it as it
// is, with the request header Accept-Encoding: identity.
//
// # How
//
// After a read that failed, the transport sends the request again through
// its base, with Range from the byte it reached and If-Range on the
// validator: the rest if the content is the same, and all of it if not
// (RFC 9110, section 13.1.5). A 206 whose Content-Range starts at that
// byte, and that names again the validator it was asked on, the ETag or the
// Last-Modified, is the rest: its body takes the place of the one that
// failed, which is closed. The rest is held to the validator itself and not
// to the server's reading of If-Range: a 206 that names none, or another,
// is not the rest, since a server that serves a range whatever If-Range
// says would have two contents joined. A server has to say an ETag again
// in a 206 and may leave a Last-Modified out (section 15.3.7): one that
// does has nothing carried on.
//
// The content has one length: the Content-Length of the first answer, or,
// when that gave none, the length the first rest names. A rest names a
// range that fits it, and the same length if it names one; with no length
// from either there is no end to read to, and no carrying on. What is read
// is held to it. No byte is given past the range a rest names, nor past
// the content's length. A body that ends before the length is a read that
// failed, a rest's as the first one's: a server may send less than it was
// asked, and is asked again, which counts. Every byte of the length is
// the end, whatever the body in place says then. With no length the first
// body ends where it says it does, and the end is io.EOF itself: an error
// that wraps it is a failure.
//
// The body in place is closed before its rest is asked for, and when a read
// reports the content's end: what its base gives back at a body's end, a
// connection or one place of so many, is free for the request for the rest,
// and for the caller's next whether the caller closes or not. One that has
// given all it named is read once more first, for no byte, so that it may
// say its own end and leave its connection whole; that read waits as any
// does.
//
// Anything else ends it, and the read fails with the error of the read
// that failed, which its own wraps: the content changed, the server does
// not serve ranges, or it answered with another status. Nothing is spliced
// and nothing starts over: the bytes already given cannot be taken back,
// and a caller that wants the new content asks again itself. An answer
// worth waiting out, a 503 for one, is the affair of a retrying transport
// under this one.
//
// A request for the rest that fails, with no response at all, counts as
// one and is followed by the next.
//
// The requests for the rest are copies of the caller's request as it was
// given, which is the caller's again once the body is closed. They have
// the caller's context, and one of their own under it that is done when
// the body is: read to its end, failed for good, or closed.
//
// # How many times, and when
//
// [Options.Retries] is how many requests for the rest one response gets,
// all told: it is not counted anew after one that brought bytes, so that a
// server that gives a byte for each ends too. When they are spent the read
// fails with the error of the read that failed last, which its own wraps.
//
// The error of a read that fails once its rest was asked for says so after
// the one it wraps: how many requests were made for the rest, and what
// became of the last. That is the error it failed with, the status of an
// answer that was not the rest, or, when the last brought a rest whose read
// failed in turn, that no more are made. It is text: errors.Is finds the
// read's error in it, and not the error of a request for the rest, which is
// another exchange's. The read of a body that was closed, or whose context
// is done, says none of it.
//
// Each waits first: from [Options.Backoff], doubled each time up to
// [Options.MaxBackoff], drawn as package retry draws its own. The wait is
// made within the read, which a done context ends: the error is then the
// context's, and wraps the read's, and so it is of a context that is done
// as the wait ends, with nothing asked. Closing the body ends it too.
//
// A request for the rest is a log/slog record at the debug level, with the
// method, the host, the byte reached and the read's error. So is one that
// failed, with its error, and an answer that is not the rest, with its
// status. The package writes neither the path nor the query; an error a
// transport words with the URL in it is logged, and said by the read that
// gives up, as that transport worded it.
package resume
