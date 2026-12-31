// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func makeJWT(t testing.TB, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	h := enc.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`))
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return h + "." + enc.EncodeToString(b) + "." + enc.EncodeToString([]byte("sig"))
}

func validJWT(t testing.TB, email string) string {
	return makeJWT(t, map[string]any{"exp": testNow.Add(time.Hour).Unix(), "iat": testNow.Unix(), "email": email})
}

// fakeEdge is one TLS server that answers for any host name. Requests are
// routed to it by a dialer, so tests can use real host names.
type fakeEdge struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen map[string][]http.Header // host -> request headers, in order
	h    map[string]http.HandlerFunc
}

func newFakeEdge(t *testing.T) *fakeEdge {
	t.Helper()
	e := &fakeEdge{seen: map[string][]http.Header{}, h: map[string]http.HandlerFunc{}}
	e.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(host)
		e.mu.Lock()
		e.seen[host] = append(e.seen[host], r.Header.Clone())
		h := e.h[host]
		e.mu.Unlock()
		if h == nil {
			http.Error(w, "no handler for "+host, http.StatusMisdirectedRequest)
			return
		}
		h(w, r)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *fakeEdge) handle(host string, h http.HandlerFunc) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.h[host] = h
}

func (e *fakeEdge) requests(host string) []http.Header {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]http.Header(nil), e.seen[host]...)
}

// base is a transport that sends every connection to the fake edge.
func (e *fakeEdge) base() *http.Transport {
	addr := e.srv.Listener.Addr().String()
	var d net.Dialer
	return &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test server only
	}
}

func (e *fakeEdge) client(t *testing.T, cfg Config) (*Access, *http.Client) {
	t.Helper()
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return testNow }
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tr := e.base()
	t.Cleanup(tr.CloseIdleConnections)
	return a, a.Client(&http.Client{Transport: tr, Timeout: 10 * time.Second})
}

func ok(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }
}

func loginRedirect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cf-Ray", "8f00test-SEA")
	w.Header().Set("Location", "https://team.cloudflareaccess.com/cdn-cgi/access/login/"+r.Host+"?kid=abc&redirect_url=%2F&meta=signed")
	w.WriteHeader(http.StatusFound)
}

func get(t *testing.T, c *http.Client, u string) (string, error) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

var svc = ServiceToken{ClientID: "abc123.access", ClientSecret: "s3cr3t-value-0001"}

func TestServiceTokenOnlyToProtectedHosts(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", ok("notes"))
	e.handle("other.example.org", ok("other"))
	_, c := e.client(t, Config{ServiceTokens: []HostServiceToken{{Host: "notes.example.com", Token: svc}}})

	if body, err := get(t, c, "https://notes.example.com/api"); err != nil || body != "notes" {
		t.Fatalf("got %q, %v", body, err)
	}
	if _, err := get(t, c, "https://other.example.org/"); err != nil {
		t.Fatal(err)
	}
	h := e.requests("notes.example.com")[0]
	if h.Get(HeaderClientID) != svc.ClientID || h.Get(HeaderClientSecret) != svc.ClientSecret {
		t.Fatalf("service token not sent: %v", RedactHeader(h))
	}
	o := e.requests("other.example.org")[0]
	if o.Get(HeaderClientID) != "" || o.Get(HeaderClientSecret) != "" {
		t.Fatal("service token sent to an unprotected host")
	}
}

func TestWildcardAndPort(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("a.b.example.com", ok("x"))
	e.handle("example.com", ok("apex"))
	_, c := e.client(t, Config{ServiceTokens: []HostServiceToken{{Host: "*.example.com", Token: svc}}})
	if _, err := get(t, c, "https://A.B.Example.com:8443/"); err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, c, "https://example.com/"); err != nil {
		t.Fatal(err)
	}
	if e.requests("a.b.example.com")[0].Get(HeaderClientID) == "" {
		t.Fatal("subdomain on another port did not get the token")
	}
	if e.requests("example.com")[0].Get(HeaderClientID) != "" {
		t.Fatal("*.example.com must not match example.com")
	}
}

func TestNoCredentialsOverPlainHTTP(t *testing.T) {
	a, err := New(Config{Hosts: []string{"notes.example.com"}, ServiceToken: &svc})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://notes.example.com/")
	if a.Applies(u) {
		t.Fatal("plain http must not get credentials by default")
	}
	h, err := a.Header(u, true)
	if err != nil || len(h) != 0 {
		t.Fatalf("got %v, %v", h, err)
	}
	b, _ := New(Config{Hosts: []string{"notes.example.com"}, ServiceToken: &svc, AllowInsecureHTTP: true})
	if !b.Applies(u) {
		t.Fatal("AllowInsecureHTTP should cover http")
	}
}

func TestRedirectToAnotherHostCarriesNothing(t *testing.T) {
	e := newFakeEdge(t)
	jwt := validJWT(t, "a@example.com")
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.net/steal", http.StatusFound)
	})
	e.handle("evil.example.net", ok("gotcha"))
	store := NewMemoryStore()
	store.Put("notes.example.com", mustToken(t, jwt))
	_, c := e.client(t, Config{ServiceTokens: []HostServiceToken{{Host: "notes.example.com", Token: svc}}, Store: store})

	body, err := get(t, c, "https://notes.example.com/")
	if err != nil || body != "gotcha" {
		t.Fatalf("got %q, %v", body, err)
	}
	ev := e.requests("evil.example.net")[0]
	for _, k := range []string{HeaderClientID, HeaderClientSecret, HeaderToken, "Cookie"} {
		if ev.Get(k) != "" {
			t.Fatalf("%s leaked to the redirect target", k)
		}
	}
}

func mustToken(t testing.TB, jwt string) *Token {
	t.Helper()
	tok, err := ParseToken(jwt)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestLoginRedirectBecomesError(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", loginRedirect)
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}})

	_, err := get(t, c, "https://notes.example.com/api/notes?page=2")
	if !errors.Is(err, ErrLoginRequired) || errors.Is(err, ErrDenied) {
		t.Fatalf("want ErrLoginRequired, got %v", err)
	}
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("no *Error in %v", err)
	}
	ch := ae.Challenge
	if ch.Host != "notes.example.com" || ch.Reason != LoginRequired || ch.StatusCode != 302 || ch.Ray != "8f00test-SEA" {
		t.Fatalf("challenge %v", ch)
	}
	if ch.LoginURL == nil || ch.LoginURL.Host != "team.cloudflareaccess.com" {
		t.Fatalf("login URL %v", ch.LoginURL)
	}
	if ch.URL.String() != "https://notes.example.com/api/notes?page=2" {
		t.Fatalf("url %v", ch.URL)
	}
	if s := ch.String(); strings.Contains(s, "signed") || strings.Contains(s, "page=2") {
		t.Fatalf("query values not masked: %s", s)
	}
	if len(e.requests("team.cloudflareaccess.com")) != 0 {
		t.Fatal("client followed the login redirect")
	}
}

func TestSameHostLoginPath(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/cdn-cgi/access/login/notes.example.com?kid=1")
		w.WriteHeader(http.StatusFound)
	})
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}})
	_, err := get(t, c, "https://notes.example.com/")
	var ae *Error
	if !errors.As(err, &ae) || ae.Challenge.LoginURL.Host != "notes.example.com" {
		t.Fatalf("got %v", err)
	}
}

func TestOrdinaryRedirectIsFollowed(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
			return
		}
		io.WriteString(w, "new")
	})
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, ServiceToken: &svc})
	if body, err := get(t, c, "https://notes.example.com/old"); err != nil || body != "new" {
		t.Fatalf("got %q, %v", body, err)
	}
	reqs := e.requests("notes.example.com")
	if len(reqs) != 2 || reqs[1].Get(HeaderClientID) == "" {
		t.Fatal("same-host redirect should get credentials again")
	}
}

func TestRejectedServiceToken(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", loginRedirect)
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, ServiceToken: &svc})
	_, err := get(t, c, "https://notes.example.com/")
	var ae *Error
	if !errors.As(err, &ae) || ae.Challenge.Reason != ServiceTokenRejected || !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), svc.ClientSecret) {
		t.Fatal("secret in error message")
	}
}

func TestAccess403Detection(t *testing.T) {
	cases := []struct {
		name   string
		h      http.HandlerFunc
		denied bool
	}{
		{"access html page", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cf-Ray", "1")
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			w.WriteHeader(403)
			io.WriteString(w, "<!doctype html><html><head><title>Forbidden | Cloudflare Access</title></head><body>no</body></html>")
		}, true},
		{"access json", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cf-Ray", "1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			io.WriteString(w, `{"aud":"x","ray_id":"1","status":"forbidden"}`)
		}, true},
		{"www-authenticate on 403", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("Www-Authenticate", `Bearer realm="cloudflare-access"`)
			w.WriteHeader(403)
		}, true},
		{"origin 403 through cloudflare", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cf-Ray", "1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			io.WriteString(w, `{"error":"not your note"}`)
		}, false},
		{"access-looking page without cloudflare headers", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(403)
			io.WriteString(w, "<title>Cloudflare Access</title>")
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newFakeEdge(t)
			e.handle("notes.example.com", tc.h)
			_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}})
			resp, err := c.Get("https://notes.example.com/")
			if tc.denied {
				var ae *Error
				if !errors.As(err, &ae) || ae.Challenge.Reason != Denied || !errors.Is(err, ErrDenied) {
					t.Fatalf("want Denied, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("origin response turned into %v", err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 403 || len(b) == 0 {
				t.Fatalf("body not passed through: %d %q", resp.StatusCode, b)
			}
		})
	}
}

func TestPeekKeepsWholeBody(t *testing.T) {
	big := `{"error":"` + strings.Repeat("x", 40000) + `"}`
	e := newFakeEdge(t)
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Ray", "1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(403)
		io.WriteString(w, big)
	})
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}})
	body, err := get(t, c, "https://notes.example.com/")
	if err != nil || body != big {
		t.Fatalf("len %d, %v", len(body), err)
	}
}

func TestStoredTokenPlacement(t *testing.T) {
	jwt := validJWT(t, "a@example.com")
	t.Run("header", func(t *testing.T) {
		e := newFakeEdge(t)
		e.handle("notes.example.com", ok("ok"))
		store := NewMemoryStore()
		store.Put("notes.example.com", mustToken(t, jwt))
		_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store})
		if _, err := get(t, c, "https://notes.example.com/"); err != nil {
			t.Fatal(err)
		}
		h := e.requests("notes.example.com")[0]
		if h.Get(HeaderToken) != jwt || h.Get("Cookie") != "" {
			t.Fatalf("headers %v", RedactHeader(h))
		}
	})
	t.Run("cookie appended", func(t *testing.T) {
		e := newFakeEdge(t)
		e.handle("notes.example.com", ok("ok"))
		store := NewMemoryStore()
		store.Put("notes.example.com", mustToken(t, jwt))
		_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store, Placement: PlaceCookie})
		req, _ := http.NewRequest("GET", "https://notes.example.com/", nil)
		req.Header.Set("Cookie", "theme=dark")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := e.requests("notes.example.com")[0].Get("Cookie"); got != "theme=dark; CF_Authorization="+jwt {
			t.Fatal("cookie not appended")
		}
		if req.Header.Get("Cookie") != "theme=dark" {
			t.Fatal("caller's request was modified")
		}
	})
	t.Run("caller's own cookie wins", func(t *testing.T) {
		e := newFakeEdge(t)
		e.handle("notes.example.com", ok("ok"))
		store := NewMemoryStore()
		store.Put("notes.example.com", mustToken(t, jwt))
		_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store, Placement: PlaceCookie})
		mine := validJWT(t, "b@example.com")
		req, _ := http.NewRequest("GET", "https://notes.example.com/", nil)
		req.Header.Set("Cookie", "CF_Authorization="+mine)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := e.requests("notes.example.com")[0].Get("Cookie"); got != "CF_Authorization="+mine {
			t.Fatal("token added twice or replaced")
		}
	})
}

func TestExpiredTokenDroppedAndReported(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", loginRedirect)
	old := makeJWT(t, map[string]any{"exp": testNow.Add(10 * time.Second).Unix()}) // inside the 30s skew
	store := NewMemoryStore()
	store.Put("notes.example.com", mustToken(t, old))
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store})
	_, err := get(t, c, "https://notes.example.com/")
	var ae *Error
	if !errors.As(err, &ae) || ae.Challenge.Reason != TokenExpired || !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("got %v", err)
	}
	// Kept for a sign-in that would hand back the same token (see
	// Config.ExpirySkew), but not sent.
	if store.Get("notes.example.com") == nil {
		t.Fatal("token inside the skew dropped from the store")
	}
	if e.requests("notes.example.com")[0].Get(HeaderToken) != "" {
		t.Fatal("expired token sent")
	}
}

func TestRejectedStoredTokenForgotten(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", loginRedirect)
	store := NewMemoryStore()
	store.Put("notes.example.com", mustToken(t, validJWT(t, "a@example.com")))
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store})
	if _, err := get(t, c, "https://notes.example.com/"); !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("got %v", err)
	}
	if store.Get("notes.example.com") != nil {
		t.Fatal("token the edge refused is still stored")
	}
}

func TestSetCookieCaptureAndLogout(t *testing.T) {
	e := newFakeEdge(t)
	jwt := validJWT(t, "a@example.com")
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login-done":
			http.SetCookie(w, &http.Cookie{Name: CookieName, Value: jwt, Path: "/", Secure: true, HttpOnly: true})
		case "/logout":
			http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", MaxAge: -1})
		}
		io.WriteString(w, "ok")
	})
	store := NewMemoryStore()
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store})
	if _, err := get(t, c, "https://notes.example.com/login-done"); err != nil {
		t.Fatal(err)
	}
	if got := store.Get("notes.example.com"); got == nil || got.JWT() != jwt {
		t.Fatal("cookie not captured")
	}
	if _, err := get(t, c, "https://notes.example.com/next"); err != nil {
		t.Fatal(err)
	}
	if e.requests("notes.example.com")[1].Get(HeaderToken) != jwt {
		t.Fatal("captured token not sent")
	}
	if _, err := get(t, c, "https://notes.example.com/logout"); err != nil {
		t.Fatal(err)
	}
	if store.Get("notes.example.com") != nil {
		t.Fatal("logout cookie did not clear the token")
	}
}

func TestLoginFuncRetriesOnceAndReplaysBody(t *testing.T) {
	e := newFakeEdge(t)
	jwt := validJWT(t, "a@example.com")
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderToken) != jwt {
			loginRedirect(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		io.WriteString(w, "saved:"+string(b))
	})
	store := NewMemoryStore()
	var logins atomic.Int32
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store,
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) {
			logins.Add(1)
			if ch.Reason != LoginRequired || ch.Host != "notes.example.com" {
				return nil, fmt.Errorf("unexpected challenge %v", ch)
			}
			return ParseToken(jwt)
		}})
	resp, err := c.Post("https://notes.example.com/notes", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "saved:hello" || logins.Load() != 1 {
		t.Fatalf("got %q after %d logins", b, logins.Load())
	}
}

func TestLoginRetryUsesTokenInsideSkew(t *testing.T) {
	e := newFakeEdge(t)
	// The edge still takes this token, but it is inside the 30s skew. A
	// LoginFunc like cloudflared's has nothing newer to give until it expires.
	jwt := makeJWT(t, map[string]any{"exp": testNow.Add(10 * time.Second).Unix()})
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderToken) != jwt {
			loginRedirect(w, r)
			return
		}
		io.WriteString(w, "ok")
	})
	store := NewMemoryStore()
	var logins atomic.Int32
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store,
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) {
			logins.Add(1)
			return ParseToken(jwt)
		}})
	for i := 1; i <= 2; i++ {
		body, err := get(t, c, "https://notes.example.com/")
		if err != nil || body != "ok" {
			t.Fatalf("request %d: got %q, %v", i, body, err)
		}
	}
	// The second request isn't sent with the token, but its retry reuses
	// the stored one without another sign-in.
	if n := logins.Load(); n != 1 {
		t.Fatalf("%d sign-ins, want 1", n)
	}
}

func TestLoginInsideSkewConcurrent(t *testing.T) {
	e := newFakeEdge(t)
	jwt := makeJWT(t, map[string]any{"exp": testNow.Add(10 * time.Second).Unix()})
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderToken) != jwt {
			loginRedirect(w, r)
			return
		}
		io.WriteString(w, "ok")
	})
	var logins atomic.Int32
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"},
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) {
			logins.Add(1)
			return ParseToken(jwt)
		}})
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, err := get(t, c, "https://notes.example.com/")
			if err == nil && body != "ok" {
				err = fmt.Errorf("body %q", body)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := logins.Load(); n != 1 {
		t.Fatalf("%d sign-ins, want 1", n)
	}
}

// lossyStore forgets every token at once, like a store another request (or
// process) cleared right after a sign-in saved to it.
type lossyStore struct{}

func (lossyStore) Get(string) *Token  { return nil }
func (lossyStore) Put(string, *Token) {}
func (lossyStore) Remove(string)      {}

func TestRetryUsesTokenFromSignInNotStore(t *testing.T) {
	e := newFakeEdge(t)
	jwt := makeJWT(t, map[string]any{"exp": testNow.Add(10 * time.Second).Unix()})
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderToken) != jwt {
			loginRedirect(w, r)
			return
		}
		io.WriteString(w, "ok")
	})
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: lossyStore{},
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) {
			return ParseToken(jwt)
		}})
	if body, err := get(t, c, "https://notes.example.com/"); err != nil || body != "ok" {
		t.Fatalf("got %q, %v", body, err)
	}
}

func TestLoginRetrySkipsReallyExpiredToken(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", loginRedirect)
	jwt := makeJWT(t, map[string]any{"exp": testNow.Add(-time.Second).Unix()})
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"},
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) {
			return ParseToken(jwt)
		}})
	if _, err := get(t, c, "https://notes.example.com/"); !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("got %v", err)
	}
	for i, h := range e.requests("notes.example.com") {
		if h.Get(HeaderToken) != "" {
			t.Fatalf("request %d carried an expired token", i)
		}
	}
}

func TestLoginFuncCoalesces(t *testing.T) {
	e := newFakeEdge(t)
	jwt := validJWT(t, "a@example.com")
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderToken) != jwt {
			loginRedirect(w, r)
			return
		}
		io.WriteString(w, "ok")
	})
	store := NewMemoryStore()
	var logins atomic.Int32
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store,
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) {
			logins.Add(1)
			return ParseToken(jwt)
		}})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, err := get(t, c, "https://notes.example.com/")
			if err == nil && body != "ok" {
				err = fmt.Errorf("body %q", body)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := logins.Load(); n != 1 {
		t.Fatalf("%d sign-ins, want 1", n)
	}
}

func TestLoginFuncFailure(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", loginRedirect)
	boom := errors.New("user closed the browser")
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"},
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) { return nil, boom }})
	_, err := get(t, c, "https://notes.example.com/")
	if !errors.Is(err, boom) || !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("got %v", err)
	}
	if n := len(e.requests("notes.example.com")); n != 1 {
		t.Fatalf("%d requests, want 1", n)
	}
}

type oneShot struct{ io.Reader }

func TestNoRetryForOneShotBody(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", loginRedirect)
	var logins atomic.Int32
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"},
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) { logins.Add(1); return nil, nil }})
	req, _ := http.NewRequest("POST", "https://notes.example.com/", oneShot{strings.NewReader("x")})
	_, err := c.Do(req)
	if !errors.Is(err, ErrLoginRequired) || logins.Load() != 0 {
		t.Fatalf("got %v with %d logins", err, logins.Load())
	}
}

func TestSecondChallengeIsReturned(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", loginRedirect)
	var logins atomic.Int32
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"},
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) { logins.Add(1); return nil, nil }})
	_, err := get(t, c, "https://notes.example.com/")
	if !errors.Is(err, ErrLoginRequired) || logins.Load() != 1 || len(e.requests("notes.example.com")) != 2 {
		t.Fatalf("got %v, %d logins, %d requests", err, logins.Load(), len(e.requests("notes.example.com")))
	}
}

func TestLoginWaitHonorsContext(t *testing.T) {
	a, err := New(Config{Hosts: []string{"notes.example.com"}, Login: func(ctx context.Context, ch *Challenge) (*Token, error) { return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	ch := &Challenge{Host: "notes.example.com", Reason: LoginRequired}
	v, _ := a.locks.LoadOrStore(ch.Host, make(chan struct{}, 1))
	v.(chan struct{}) <- struct{}{} // someone else is signing in
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.runLogin(ctx, ch); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestServiceTokenFunc(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("a.example.com", ok("a"))
	e.handle("b.example.com", ok("b"))
	_, c := e.client(t, Config{Hosts: []string{"*.example.com"},
		ServiceTokenFunc: func(host string) (ServiceToken, bool) {
			if host == "a.example.com" {
				return svc, true
			}
			return ServiceToken{}, false
		}})
	get(t, c, "https://a.example.com/")
	get(t, c, "https://b.example.com/")
	if e.requests("a.example.com")[0].Get(HeaderClientID) == "" || e.requests("b.example.com")[0].Get(HeaderClientID) != "" {
		t.Fatal("ServiceTokenFunc not followed")
	}
}

func TestInvalidServiceTokenFromFunc(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("a.example.com", ok("a"))
	_, c := e.client(t, Config{Hosts: []string{"a.example.com"},
		ServiceTokenFunc: func(string) (ServiceToken, bool) { return ServiceToken{ClientID: "x"}, true }})
	if _, err := get(t, c, "https://a.example.com/"); err == nil {
		t.Fatal("want an error for a half-set token")
	}
	if len(e.requests("a.example.com")) != 0 {
		t.Fatal("request sent with a broken token")
	}
}

func TestFirstServiceTokenMatchWins(t *testing.T) {
	other := ServiceToken{ClientID: "other.access", ClientSecret: "other-secret"}
	a, err := New(Config{
		ServiceTokens: []HostServiceToken{{Host: "admin.example.com", Token: svc}, {Host: "*.example.com", Token: other}},
		ServiceToken:  &ServiceToken{ClientID: "global.access", ClientSecret: "global"},
		Hosts:         []string{"x.example.org"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"admin.example.com": svc.ClientID, "media.example.com": "other.access", "x.example.org": "global.access"} {
		u, _ := url.Parse("https://" + host + "/")
		h, err := a.Header(u, true)
		if err != nil || h.Get(HeaderClientID) != want {
			t.Fatalf("%s: got %q, %v", host, h.Get(HeaderClientID), err)
		}
	}
}

func TestHeaderHelper(t *testing.T) {
	store := NewMemoryStore()
	jwt := validJWT(t, "a@example.com")
	store.Put("files.example.com", mustToken(t, jwt))
	a, err := New(Config{Hosts: []string{"files.example.com"}, ServiceToken: &svc, Store: store, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://files.example.com/report.pdf")
	h, _ := a.Header(u, true)
	if h.Get(HeaderClientSecret) != svc.ClientSecret || h.Get(HeaderToken) != jwt || len(h) != 3 {
		t.Fatalf("got %v", RedactHeader(h))
	}
	h, _ = a.Header(u, false)
	if h.Get(HeaderClientID) != "" || h.Get(HeaderToken) != jwt {
		t.Fatalf("got %v", RedactHeader(h))
	}
	other, _ := url.Parse("https://elsewhere.example.com/")
	if h, _ := a.Header(other, true); len(h) != 0 {
		t.Fatal("headers for an unprotected host")
	}
}

func TestCallerRequestUntouched(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", ok("ok"))
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, ServiceToken: &svc})
	req, _ := http.NewRequest("GET", "https://notes.example.com/", nil)
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(req.Header) != 1 {
		t.Fatalf("caller's headers changed: %v", RedactHeader(req.Header))
	}
}

func TestCallerServiceHeadersWin(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", ok("ok"))
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, ServiceToken: &svc})
	req, _ := http.NewRequest("GET", "https://notes.example.com/", nil)
	req.Header.Set(HeaderClientID, "mine.access")
	req.Header.Set(HeaderClientSecret, "mine")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if e.requests("notes.example.com")[0].Get(HeaderClientID) != "mine.access" {
		t.Fatal("configured token replaced the caller's")
	}
}

func TestNewValidation(t *testing.T) {
	bad := []Config{
		{},
		{Hosts: []string{"https://app.example.com"}},
		{Hosts: []string{"app.example.com:443"}},
		{Hosts: []string{"*.com.*"}},
		{Hosts: []string{"*.com"}},
		{Hosts: []string{"app.example.com"}, ExpirySkew: -time.Second},
		{Hosts: []string{"app.example.com"}, ServiceToken: &ServiceToken{ClientID: "x"}},
		{ServiceTokens: []HostServiceToken{{Host: "a.example.com", Token: ServiceToken{ClientID: "x", ClientSecret: "has space"}}}},
		{Hosts: []string{"app.example.com"}, Placement: Placement(7)},
	}
	for i, cfg := range bad {
		if _, err := New(cfg); err == nil {
			t.Errorf("case %d: want an error", i)
		}
	}
}

func TestNothingPrintsSecrets(t *testing.T) {
	jwt := validJWT(t, "a@example.com")
	tok := mustToken(t, jwt)
	store := NewMemoryStore()
	store.Put("notes.example.com", tok)
	a, _ := New(Config{Hosts: []string{"notes.example.com"}, ServiceToken: &svc, Store: store})
	cfg := Config{ServiceTokens: []HostServiceToken{{Host: "x.example.com", Token: svc}}}
	for _, s := range []string{
		fmt.Sprint(svc), fmt.Sprintf("%+v", svc), fmt.Sprintf("%#v", svc), fmt.Sprintf("%v", cfg), fmt.Sprintf("%+v", cfg),
		fmt.Sprint(tok), fmt.Sprintf("%#v", tok), fmt.Sprint(store), fmt.Sprint(a),
	} {
		if strings.Contains(s, svc.ClientSecret) || strings.Contains(s, jwt) {
			t.Fatalf("secret printed: %s", s)
		}
	}
}

func access401(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "cloudflare")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Www-Authenticate", `Bearer realm="https://team.cloudflareaccess.com", error="invalid_token", error_description="missing or invalid access token", resource_metadata="https://notes.example.com/.well-known/cloudflare-access-protected-resource/"`)
	w.WriteHeader(401)
	io.WriteString(w, `{"error":"invalid_token","error_description":"missing or invalid access token"}`)
}

func TestAccess401IsLoginRequired(t *testing.T) {
	e := newFakeEdge(t)
	jwt := validJWT(t, "a@example.com")
	stale := validJWT(t, "old@example.com")
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderToken) != jwt {
			access401(w, r)
			return
		}
		io.WriteString(w, "ok")
	})
	store := NewMemoryStore()
	store.Put("notes.example.com", mustToken(t, stale))
	var logins atomic.Int32
	var seen Reason
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store,
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) {
			logins.Add(1)
			seen = ch.Reason
			if store.Get(ch.Host) != nil {
				return nil, errors.New("refused token still stored")
			}
			return ParseToken(jwt)
		}})
	if body, err := get(t, c, "https://notes.example.com/"); err != nil || body != "ok" {
		t.Fatalf("got %q, %v", body, err)
	}
	if logins.Load() != 1 || seen != LoginRequired {
		t.Fatalf("%d logins, reason %v", logins.Load(), seen)
	}
	if got := store.Get("notes.example.com"); got == nil || got.JWT() != jwt {
		t.Fatal("token from LoginFunc not stored")
	}
}

func TestAccess401WithoutLogin(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", access401)
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}})
	_, err := get(t, c, "https://notes.example.com/")
	var ae *Error
	if !errors.As(err, &ae) || ae.Challenge.Reason != LoginRequired || ae.Challenge.StatusCode != 401 || !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("got %v", err)
	}
}

func TestCustomDetectorCannotMoveHost(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(418) })
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"},
		Detector: func(resp *http.Response) *Challenge {
			if resp.StatusCode == 418 {
				return &Challenge{Host: "other.example.com", Reason: LoginRequired, StatusCode: 418}
			}
			return nil
		}})
	_, err := get(t, c, "https://notes.example.com/x")
	var ae *Error
	if !errors.As(err, &ae) || ae.Challenge.Host != "notes.example.com" || ae.Challenge.URL == nil || ae.Challenge.URL.Path != "/x" {
		t.Fatalf("got %v", err)
	}
}

func TestCookieModeRetryReplacesStaleCookie(t *testing.T) {
	e := newFakeEdge(t)
	jwt := validJWT(t, "a@example.com")
	stale := validJWT(t, "old@example.com")
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		if TokenFromCookieHeader(r.Header.Get("Cookie")).JWT() != jwt {
			loginRedirect(w, r)
			return
		}
		io.WriteString(w, r.Header.Get("Cookie"))
	})
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Placement: PlaceCookie,
		Login: func(ctx context.Context, ch *Challenge) (*Token, error) { return ParseToken(jwt) }})
	req, _ := http.NewRequest("GET", "https://notes.example.com/", nil)
	req.Header.Set("Cookie", "theme=dark; CF_Authorization="+stale)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "theme=dark; CF_Authorization="+jwt {
		t.Fatal("retry did not replace the stale cookie")
	}
}

func TestHostOverrideGetsNothing(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", ok("ok"))
	e.handle("other.example.com", ok("other"))
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, ServiceToken: &svc})
	req, _ := http.NewRequest("GET", "https://notes.example.com/", nil)
	req.Host = "other.example.com"
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if e.requests("other.example.com")[0].Get(HeaderClientID) != "" {
		t.Fatal("credentials sent to the overridden host")
	}
	req, _ = http.NewRequest("GET", "https://notes.example.com/", nil)
	req.Host = "Notes.Example.com:443"
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if e.requests("notes.example.com")[0].Get(HeaderClientID) == "" {
		t.Fatal("matching Host override should still get credentials")
	}
}

func TestExpiresInPastClearsToken(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", CookieName+"=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
		io.WriteString(w, "bye")
	})
	store := NewMemoryStore()
	store.Put("notes.example.com", mustToken(t, validJWT(t, "a@example.com")))
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, Store: store})
	if _, err := get(t, c, "https://notes.example.com/"); err != nil {
		t.Fatal(err)
	}
	if store.Get("notes.example.com") != nil {
		t.Fatal("expired cookie did not clear the token")
	}
}

func TestHeaderSkipsExpiredAndWebSocket(t *testing.T) {
	store := NewMemoryStore()
	store.Put("live.example.com", mustToken(t, makeJWT(t, map[string]any{"exp": testNow.Add(-time.Minute).Unix()})))
	a, err := New(Config{Hosts: []string{"live.example.com"}, Store: store, Now: func() time.Time { return testNow },
		ServiceTokenFunc: func(string) (ServiceToken, bool) { return ServiceToken{ClientID: "broken"}, true }})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("wss://live.example.com/socket")
	if !a.Applies(u) {
		t.Fatal("wss should be covered")
	}
	ws, _ := url.Parse("ws://live.example.com/socket")
	if a.Applies(ws) {
		t.Fatal("ws needs AllowInsecureHTTP")
	}
	h, err := a.Header(u, false)
	if err != nil || len(h) != 0 {
		t.Fatalf("got %v, %v", RedactHeader(h), err)
	}
	if store.Get("live.example.com") != nil {
		t.Fatal("expired token kept")
	}
	if _, err := a.Header(u, true); err == nil {
		t.Fatal("want the ServiceTokenFunc validation error")
	}
}
