package trust_test

// The contract of a bounded connection, from its own documentation and
// from net.Conn's for a deadline (https://pkg.go.dev/net#Conn: "A deadline
// is an absolute time after which I/O operations fail instead of blocking
// [...] A zero value for t means I/O operations will not time out"):
//   - until it is given an end it is the connection under it: a deadline
//     that passes is that connection's own error, and so is any other;
//   - once it has an end, a read and a write that would wait past it fail
//     with ErrExpired, which is no timeout and holds the time of the end:
//     whether no deadline was asked, or one past the end, before the end
//     was known or after;
//   - a deadline someone asked for that comes before the end stays the one
//     in force, whichever of the two was known first, and passes as a
//     deadline does;
//   - an end only ever comes sooner: a later one changes nothing. The zero
//     time is an end like another, long past;
//   - the end is one event: once it has ended a read, no write is made, and
//     the other way round, though each direction has a deadline of its own
//     that may not have passed yet.
//
// What is held to it through a transport and a listener is in their tests.

import (
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.farcloser.world/xhttp/internal/trust"
)

// shortly is an instant near enough that a test waits for it, and far
// enough that what a test does first is done before it.
func shortly() time.Time { return time.Now().Add(300 * time.Millisecond) }

// farOff is an instant no test waits for.
func farOff() time.Time { return time.Now().Add(time.Hour) }

// joined makes a connection to this machine, bounded, whose other end
// neither reads nor writes.
func joined(t *testing.T) *trust.Bounded {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	accepted := make(chan net.Conn, 1)

	go func() {
		other, failed := listener.Accept()
		if failed != nil {
			close(accepted)

			return
		}

		accepted <- other
	}()

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	other, open := <-accepted
	if !open {
		t.Fatal("the other end was not accepted")
	}

	t.Cleanup(func() { _ = other.Close() })

	// A wait that nothing ends is ended here, and fails its test for the
	// error it then has: not the whole run, at its limit.
	guard := time.AfterFunc(20*time.Second, func() { _ = conn.Close() })

	t.Cleanup(func() { guard.Stop() })

	return trust.Bound(conn)
}

// reading waits for a byte that never comes.
func reading(conn net.Conn) error {
	_, err := conn.Read(make([]byte, 1))

	return err
}

// writing writes until the other end, which reads nothing, takes no more.
func writing(conn net.Conn) error {
	block := make([]byte, 1<<16)

	for {
		if _, err := conn.Write(block); err != nil {
			return err
		}
	}
}

// each runs run for a read and for a write, each on a connection of its
// own.
func each(t *testing.T, run func(t *testing.T, conn *trust.Bounded, wait func(net.Conn) error)) {
	t.Helper()

	for name, wait := range map[string]func(net.Conn) error{"a read": reading, "a write": writing} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			run(t, joined(t), wait)
		})
	}
}

// soon fails the test when what began at started took longer than a wait
// for an instant that is near does.
func soon(t *testing.T, started time.Time, what string) {
	t.Helper()

	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("%s: it ended after %v", what, took)
	}
}

// TestWithNoEndItIsTheConnectionUnderIt: a deadline that passes is the
// connection's own error, and so is a connection that was closed.
func TestWithNoEndItIsTheConnectionUnderIt(t *testing.T) {
	t.Parallel()

	each(t, func(t *testing.T, conn *trust.Bounded, wait func(net.Conn) error) {
		t.Helper()

		for name, set := range map[string]func(time.Time) error{
			"both directions": conn.SetDeadline,
			"each direction": func(deadline time.Time) error {
				return errors.Join(conn.SetReadDeadline(deadline), conn.SetWriteDeadline(deadline))
			},
		} {
			if err := set(shortly()); err != nil {
				t.Fatal(err)
			}

			started := time.Now()

			err := wait(conn)
			if !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, trust.ErrExpired) {
				t.Errorf("a deadline on %s, and no end: %v, want the deadline's own error", name, err)
			}

			soon(t, started, name)
		}

		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}

		if err := wait(conn); !errors.Is(err, net.ErrClosed) || errors.Is(err, trust.ErrExpired) {
			t.Errorf("a connection that was closed: %v, want net.ErrClosed", err)
		}
	})
}

// TestItEndsAtItsEnd: with no deadline asked, with one past the end, asked
// before the end was known or after, and with one taken away after: what
// waits past the end fails with ErrExpired, which is no timeout and says
// when.
func TestItEndsAtItsEnd(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(conn *trust.Bounded, end time.Time) error{
		"no deadline asked": func(conn *trust.Bounded, end time.Time) error {
			conn.Until(end)

			return nil
		},
		"a deadline past the end, asked first": func(conn *trust.Bounded, end time.Time) error {
			err := conn.SetDeadline(farOff())

			conn.Until(end)

			return err
		},
		"a deadline past the end, asked after": func(conn *trust.Bounded, end time.Time) error {
			conn.Until(end)

			return conn.SetDeadline(farOff())
		},
		"a deadline past the end, asked after of each direction": func(conn *trust.Bounded, end time.Time) error {
			conn.Until(end)

			return errors.Join(conn.SetReadDeadline(farOff()), conn.SetWriteDeadline(farOff()))
		},
		"a deadline at the end exactly, asked first": func(conn *trust.Bounded, end time.Time) error {
			err := conn.SetDeadline(end)

			conn.Until(end)

			return err
		},
		"a deadline at the end exactly, asked after": func(conn *trust.Bounded, end time.Time) error {
			conn.Until(end)

			return conn.SetDeadline(end)
		},
		"a deadline at the end exactly, asked after of each direction": func(conn *trust.Bounded, end time.Time) error {
			conn.Until(end)

			return errors.Join(conn.SetReadDeadline(end), conn.SetWriteDeadline(end))
		},
		"a deadline taken away after": func(conn *trust.Bounded, end time.Time) error {
			conn.Until(end)

			return errors.Join(conn.SetDeadline(time.Now().Add(time.Millisecond)), conn.SetDeadline(time.Time{}))
		},
		"a deadline of each direction taken away after": func(conn *trust.Bounded, end time.Time) error {
			conn.Until(end)

			return errors.Join(conn.SetReadDeadline(time.Time{}), conn.SetWriteDeadline(time.Time{}))
		},
		"a later end given after": func(conn *trust.Bounded, end time.Time) error {
			conn.Until(end)
			conn.Until(farOff())

			return nil
		},
		"a later end given first": func(conn *trust.Bounded, end time.Time) error {
			conn.Until(farOff())
			conn.Until(end)

			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			each(t, func(t *testing.T, conn *trust.Bounded, wait func(net.Conn) error) {
				t.Helper()

				end := shortly()

				if err := prepare(conn, end); err != nil {
					t.Fatal(err)
				}

				started := time.Now()

				err := wait(conn)

				var timeout net.Error

				switch {
				case !errors.Is(err, trust.ErrExpired):
					t.Errorf("%v, want ErrExpired", err)
				case errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
					t.Errorf("%v is a timeout, which a caller waits out and asks again", err)
				case !strings.Contains(err.Error(), end.UTC().Format(time.RFC3339)):
					t.Errorf("%v does not say when the connection ended, at %s", err, end.UTC().Format(time.RFC3339))
				}

				if early := time.Until(end); early > 50*time.Millisecond {
					t.Errorf("it ended %v before its end", early)
				}

				soon(t, started, name)
			})
		})
	}
}

// TestADeadlineBeforeTheEndStays: whichever of the two was known first, a
// deadline that comes before the end is the one that passes, as a deadline
// does. A server gives a handshake so long, and learns the end of its
// certificate in the middle of it.
func TestADeadlineBeforeTheEndStays(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(conn *trust.Bounded) error{
		"asked first": func(conn *trust.Bounded) error {
			err := conn.SetDeadline(shortly())

			conn.Until(farOff())

			return err
		},
		"asked first, of each direction": func(conn *trust.Bounded) error {
			err := errors.Join(conn.SetReadDeadline(shortly()), conn.SetWriteDeadline(shortly()))

			conn.Until(farOff())

			return err
		},
		"asked first, and the end given twice": func(conn *trust.Bounded) error {
			err := conn.SetDeadline(shortly())

			conn.Until(farOff())
			conn.Until(farOff().Add(-time.Minute))

			return err
		},
		"asked after": func(conn *trust.Bounded) error {
			conn.Until(farOff())

			return conn.SetDeadline(shortly())
		},
		"asked after, of each direction": func(conn *trust.Bounded) error {
			conn.Until(farOff())

			return errors.Join(conn.SetReadDeadline(shortly()), conn.SetWriteDeadline(shortly()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			each(t, func(t *testing.T, conn *trust.Bounded, wait func(net.Conn) error) {
				t.Helper()

				if err := prepare(conn); err != nil {
					t.Fatal(err)
				}

				started := time.Now()

				err := wait(conn)
				if !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, trust.ErrExpired) {
					t.Errorf("%v, want the deadline's own error", err)
				}

				soon(t, started, name)
			})
		})
	}
}

// TestOneDirectionsDeadlineIsNotTheOthers: a deadline asked of the reads
// leaves the writes to the end, and the other way round.
func TestOneDirectionsDeadlineIsNotTheOthers(t *testing.T) {
	t.Parallel()

	for name, at := range map[string]struct {
		set       func(conn *trust.Bounded, deadline time.Time) error
		deadlined func(net.Conn) error
		ended     func(net.Conn) error
	}{
		"a deadline of the reads":  {(*trust.Bounded).SetReadDeadline, reading, writing},
		"a deadline of the writes": {(*trust.Bounded).SetWriteDeadline, writing, reading},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conn := joined(t)

			if err := at.set(conn, time.Now().Add(100*time.Millisecond)); err != nil {
				t.Fatal(err)
			}

			conn.Until(shortly())

			if err := at.deadlined(conn); !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, trust.ErrExpired) {
				t.Errorf("the direction that has the deadline: %v, want the deadline's own error", err)
			}

			started := time.Now()

			if err := at.ended(conn); !errors.Is(err, trust.ErrExpired) {
				t.Errorf("the direction that has none: %v, want ErrExpired", err)
			}

			soon(t, started, name)
		})
	}
}

// TestTheZeroTimeIsAnEnd: a certificate may say it ends at the first instant
// there is. That is an end, and long past: the connection has ended, whether
// it had a later end before or none.
func TestTheZeroTimeIsAnEnd(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(conn *trust.Bounded){
		"with no end before": func(conn *trust.Bounded) { conn.Until(time.Time{}) },
		"with a later end before": func(conn *trust.Bounded) {
			conn.Until(farOff())
			conn.Until(time.Time{})
		},
		"with a later end after": func(conn *trust.Bounded) {
			conn.Until(time.Time{})
			conn.Until(farOff())
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			each(t, func(t *testing.T, conn *trust.Bounded, wait func(net.Conn) error) {
				t.Helper()

				prepare(conn)

				started := time.Now()

				err := wait(conn)
				if !errors.Is(err, trust.ErrExpired) || !strings.Contains(err.Error(), "0001-01-01T00:00:00Z") {
					t.Errorf("%v, want ErrExpired at the zero time", err)
				}

				soon(t, started, name)
			})
		})
	}
}

// lagging is a connection one of whose directions is late to see a deadline
// pass, as a connection's two deadlines are two timers: its reads fail once
// the deadline has passed and its writes are taken whatever it is, or the
// other way round. It counts what it was asked to read and to write.
type lagging struct {
	net.Conn

	// writesLate is set when the writes are the late direction.
	writesLate bool

	mu          sync.Mutex
	deadline    time.Time
	read, wrote int
}

func (l *lagging) Read([]byte) (int, error) {
	l.mu.Lock()
	l.read++
	l.mu.Unlock()

	if !l.writesLate {
		return 1, nil
	}

	return 0, l.wait()
}

func (l *lagging) Write(from []byte) (int, error) {
	l.mu.Lock()
	l.wrote++
	l.mu.Unlock()

	if l.writesLate {
		return len(from), nil
	}

	return 0, l.wait()
}

func (l *lagging) SetDeadline(deadline time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.deadline = deadline

	return nil
}

func (l *lagging) SetReadDeadline(deadline time.Time) error  { return l.SetDeadline(deadline) }
func (l *lagging) SetWriteDeadline(deadline time.Time) error { return l.SetDeadline(deadline) }

// wait fails as a read or a write does whose deadline passes.
func (l *lagging) wait() error {
	for {
		l.mu.Lock()
		due := l.deadline
		l.mu.Unlock()

		if !due.IsZero() && !time.Now().Before(due) {
			return os.ErrDeadlineExceeded
		}

		time.Sleep(time.Millisecond)
	}
}

// asked is how many times it was asked to read, and to write.
func (l *lagging) asked() (read, wrote int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.read, l.wrote
}

// TestTheEndIsOneEvent: once the end has ended a read, a write is not made,
// though the connection under it would still take one; and once it has
// ended a write, no read is made.
func TestTheEndIsOneEvent(t *testing.T) {
	t.Parallel()

	for name, writesLate := range map[string]bool{
		"a write after the end ended a read": true,
		"a read after the end ended a write": false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			under := &lagging{writesLate: writesLate}
			conn := trust.Bound(under)

			first, then := conn.Read, conn.Write
			if !writesLate {
				first, then = conn.Write, conn.Read
			}

			// Before the end, the late direction is the connection's own.
			if _, err := then(make([]byte, 1)); err != nil {
				t.Fatalf("before any end: %v", err)
			}

			conn.Until(time.Now().Add(50 * time.Millisecond))

			if _, err := first(make([]byte, 1)); !errors.Is(err, trust.ErrExpired) {
				t.Fatalf("the direction that sees the end: %v, want ErrExpired", err)
			}

			before, after := under.asked()

			done, err := then(make([]byte, 1))
			if done != 0 || !errors.Is(err, trust.ErrExpired) {
				t.Errorf("the other direction, after: %d, %v; want nothing and ErrExpired", done, err)
			}

			// And the first again.
			if _, err = first(make([]byte, 1)); !errors.Is(err, trust.ErrExpired) {
				t.Errorf("the first direction, again: %v, want ErrExpired", err)
			}

			if read, wrote := under.asked(); read != before || wrote != after {
				t.Errorf(
					"the connection under it was asked to read %d times and to write %d after its end, want %d and %d",
					read,
					wrote,
					before,
					after,
				)
			}
		})
	}
}
