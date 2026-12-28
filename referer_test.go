package xhttp_test

// The Referer's part of the contract:
//   - net/http's client writes a Referer on a request it makes by following
//     a redirect, the address of the request before, when the request has
//     none (net/http, Client: "The Client will ... add the Referer header
//     from the most recent request URL to the new one"); no transport sends
//     that one, whatever http.Client follows the redirect, at any step of a
//     chain, and whether or not the address had a user;
//   - a Referer the caller set to that same address, on its request or in
//     its own redirect policy, is not sent either: nothing tells it from
//     net/http's;
//   - a Referer the caller set to any other value is sent as it was set.

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"

	"go.farcloser.world/xhttp"
)

// TestARedirectDoesNotTellWhereItCameFrom: "/first" leads to "/second",
// which leads to "/last", and the server keeps the Referer of each.
func TestARedirectDoesNotTellWhereItCameFrom(t *testing.T) {
	t.Parallel()

	const (
		callers  = "https://caller.test/page"
		policies = "https://policy.test/"
	)

	versions(t, func(t *testing.T, _ int, serve func(http.Handler) (string, xhttp.Config)) {
		t.Helper()

		var (
			mu   sync.Mutex
			seen []string
		)

		address, config := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()

			seen = append(seen, r.Header.Get("Referer"))
			mu.Unlock()

			switch r.URL.Path {
			case "/first":
				http.Redirect(w, r, "/second?again=secret", http.StatusFound)
			case "/second":
				http.Redirect(w, r, "/last", http.StatusFound)
			}
		}))

		first := address + "/first?token=secret"

		withUser, err := url.Parse(first)
		if err != nil {
			t.Fatal(err)
		}

		withUser.User = url.UserPassword("someone", "password")

		for name, asked := range map[string]struct {
			client *http.Client
			first  string
			set    string
			want   []string
		}{
			// What is not sent, as net/http sends it.
			"net/http's own transport": {
				client: &http.Client{Transport: &http.Transport{
					TLSClientConfig:   &tls.Config{RootCAs: config.Roots, MinVersion: tls.VersionTLS13},
					ForceAttemptHTTP2: true,
				}},
				first: first,
				want:  []string{"", first, address + "/second?again=secret"},
			},
			"net/http's own transport, an address with a user": {
				client: &http.Client{Transport: &http.Transport{
					TLSClientConfig:   &tls.Config{RootCAs: config.Roots, MinVersion: tls.VersionTLS13},
					ForceAttemptHTTP2: true,
				}},
				first: withUser.String(),
				want:  []string{"", first, address + "/second?again=secret"},
			},
			"a client of the caller's own": {
				client: &http.Client{Transport: xhttp.NewTransport(config)},
				first:  first,
				want:   []string{"", "", ""},
			},
			"NewClient": {
				client: xhttp.NewClient(config),
				first:  first,
				want:   []string{"", "", ""},
			},
			"an address with a user": {
				client: xhttp.NewClient(config),
				first:  withUser.String(),
				want:   []string{"", "", ""},
			},
			"a Referer the caller set": {
				client: xhttp.NewClient(config),
				first:  first,
				set:    callers,
				want:   []string{callers, callers, callers},
			},
			"a Referer the caller's policy sets": {
				client: &http.Client{
					Transport: xhttp.NewTransport(config),
					CheckRedirect: func(req *http.Request, _ []*http.Request) error {
						req.Header.Set("Referer", policies)

						return nil
					},
				},
				first: first,
				want:  []string{"", policies, policies},
			},
			// What a caller cannot send: the address the redirect came from.
			"a Referer the caller's policy sets to the address before": {
				client: &http.Client{
					Transport: xhttp.NewTransport(config),
					CheckRedirect: func(req *http.Request, via []*http.Request) error {
						req.Header.Set("Referer", via[len(via)-1].URL.String())

						return nil
					},
				},
				first: first,
				want:  []string{"", "", ""},
			},
			// net/http keeps the caller's on every request of the chain; it
			// names the address before on the second alone.
			"a Referer the caller set to the request's own address": {
				client: xhttp.NewClient(config),
				first:  first,
				set:    first,
				want:   []string{first, "", first},
			},
		} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, asked.first, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}

			if asked.set != "" {
				req.Header.Set("Referer", asked.set)
			}

			mu.Lock()

			seen = nil
			mu.Unlock()

			resp, err := asked.client.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}

			_ = resp.Body.Close()

			mu.Lock()

			if !slices.Equal(seen, asked.want) {
				t.Errorf("%s: the server saw the Referers %q, want %q", name, seen, asked.want)
			}

			mu.Unlock()

			asked.client.CloseIdleConnections()
		}
	})
}
