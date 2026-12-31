// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Header names Cloudflare Access reads.
const (
	HeaderClientID     = "CF-Access-Client-Id"
	HeaderClientSecret = "CF-Access-Client-Secret"
	// HeaderToken carries the application token. cloudflared sends it this way.
	HeaderToken = "cf-access-token"
)

// Placement says where the stored application token goes on a request.
type Placement int

const (
	// PlaceHeader sends the token as a cf-access-token header, like
	// cloudflared. It is the default because a cookie jar can't overwrite it.
	PlaceHeader Placement = iota
	// PlaceCookie adds CF_Authorization=<jwt> to the Cookie header, like a
	// browser.
	PlaceCookie
)

// LoginFunc runs a sign-in when a request hits a challenge that signing in can
// fix. Return the new token and Access stores it for c.Host, then retries the
// request once. Return a nil token if you saved it somewhere else yourself.
// Return an error to give up.
//
// Calls for the same host take turns, and a call is skipped when an earlier
// one already stored a token with more than two seconds left (ExpirySkew
// doesn't apply here, see Config.ExpirySkew), so a burst of requests that all hit the
// challenge leads to one successful sign-in. If a sign-in fails, the next
// waiting request tries again.
//
// It runs on the goroutine that made the request, with that request's
// context, so a client Timeout also limits how long a sign-in can take.
type LoginFunc func(ctx context.Context, c *Challenge) (*Token, error)

// HostServiceToken pairs a host pattern with the service token to send it.
type HostServiceToken struct {
	Host  string // "app.example.com" or "*.example.com"
	Token ServiceToken
}

// Config sets up Access. Only hosts listed in Hosts or ServiceTokens get
// credentials; at least one is required.
type Config struct {
	// Hosts behind Cloudflare Access: "app.example.com" or "*.example.com".
	// Matching ignores case and port. Don't use a wildcard on a domain other
	// people can also host on (*.pages.dev, *.workers.dev, *.github.io): every
	// site there would get your credentials.
	Hosts []string

	// ServiceToken is sent to every protected host that has no entry in
	// ServiceTokens. When a service token is sent and Access still answers
	// with a login page, the reason is ServiceTokenRejected and Login does not
	// run, so give service tokens and Login different hosts.
	ServiceToken *ServiceToken
	// ServiceTokens sends a token to the matching host. The first match wins.
	// Each host is also added to the protected set.
	ServiceTokens []HostServiceToken
	// ServiceTokenFunc looks the token up on every request, for tokens that
	// can change at runtime. Return false for none. When set, ServiceToken and
	// the tokens in ServiceTokens are not sent (the hosts in ServiceTokens are
	// still protected). Keep it cheap.
	ServiceTokenFunc func(host string) (ServiceToken, bool)

	// Store holds sign-in tokens per host. Defaults to a new MemoryStore.
	Store TokenStore
	// Placement of the stored token. Defaults to PlaceHeader, which is also
	// the one to use with a cookie jar.
	Placement Placement
	// Login runs a sign-in and lets the request retry once. Optional.
	Login LoginFunc
	// Detector replaces DefaultDetector.
	Detector Detector

	// AllowInsecureHTTP also sends credentials over plain http://. Only for
	// tests and trusted local networks.
	AllowInsecureHTTP bool
	// IgnoreSetCookie stops the transport from saving CF_Authorization
	// cookies that Access sets in responses.
	IgnoreSetCookie bool
	// ExpirySkew treats tokens as expired this long before exp. Zero means
	// DefaultExpirySkew. Must not be negative. Inside that window the
	// token is not sent on plain requests but stays in the store until two
	// seconds before exp (or ExpirySkew, if smaller). Until then a request
	// that gets the challenge skips the sign-in and retries with the stored
	// token, because a LoginFunc may have nothing newer: cloudflared hands
	// out its saved token until it expires. If Access revokes the token in
	// that window, requests already under way fail once, the token is
	// removed, and the next request signs in.
	ExpirySkew time.Duration
	// Now replaces time.Now, for tests.
	Now func() time.Time
}

// Access adds Cloudflare Access credentials to requests for protected hosts
// and turns Access challenges into errors. Create it with New and use it
// through Transport or Client. It is safe for concurrent use.
type Access struct {
	hosts         *hostMatcher
	serviceTokens func(host string) (ServiceToken, bool)
	store         TokenStore
	placement     Placement
	login         LoginFunc
	detect        Detector
	insecure      bool
	captureCookie bool
	skew          time.Duration
	retrySkew     time.Duration // min(skew, maxRetrySkew)
	now           func() time.Time
	locks         sync.Map // host -> chan struct{} (size 1)
}

// New checks cfg and returns an Access.
func New(cfg Config) (*Access, error) {
	patterns := append([]string(nil), cfg.Hosts...)
	type rule struct {
		m   *hostMatcher
		tok ServiceToken
	}
	var rules []rule
	for _, st := range cfg.ServiceTokens {
		if err := st.Token.Validate(); err != nil {
			return nil, fmt.Errorf("%w (host %s)", err, st.Host)
		}
		m, err := newHostMatcher([]string{st.Host})
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule{m, st.Token})
		patterns = append(patterns, st.Host)
	}
	hosts, err := newHostMatcher(patterns)
	if err != nil {
		return nil, err
	}
	if hosts.empty() {
		return nil, errors.New("cfaccess: no protected hosts: set Config.Hosts or Config.ServiceTokens")
	}
	if cfg.ServiceToken != nil {
		if err := cfg.ServiceToken.Validate(); err != nil {
			return nil, err
		}
	}
	if cfg.ExpirySkew < 0 {
		return nil, errors.New("cfaccess: ExpirySkew must not be negative")
	}
	if cfg.Placement != PlaceHeader && cfg.Placement != PlaceCookie {
		return nil, fmt.Errorf("cfaccess: unknown Placement %d", cfg.Placement)
	}
	a := &Access{
		hosts:         hosts,
		store:         cfg.Store,
		placement:     cfg.Placement,
		login:         cfg.Login,
		detect:        cfg.Detector,
		insecure:      cfg.AllowInsecureHTTP,
		captureCookie: !cfg.IgnoreSetCookie,
		skew:          cfg.ExpirySkew,
		now:           cfg.Now,
	}
	if a.store == nil {
		a.store = NewMemoryStore()
	}
	if a.detect == nil {
		a.detect = DefaultDetector
	}
	if a.skew == 0 {
		a.skew = DefaultExpirySkew
	}
	if a.now == nil {
		a.now = time.Now
	}
	a.retrySkew = min(a.skew, maxRetrySkew)
	switch {
	case cfg.ServiceTokenFunc != nil:
		a.serviceTokens = cfg.ServiceTokenFunc
	case len(rules) > 0 || cfg.ServiceToken != nil:
		global := cfg.ServiceToken
		a.serviceTokens = func(host string) (ServiceToken, bool) {
			for _, r := range rules {
				if r.m.match(host) {
					return r.tok, true
				}
			}
			if global != nil {
				return *global, true
			}
			return ServiceToken{}, false
		}
	}
	return a, nil
}

// Applies reports whether requests to u get credentials: a protected host,
// over HTTPS unless AllowInsecureHTTP is set.
func (a *Access) Applies(u *url.URL) bool {
	if u == nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "wss" && !(a.insecure && (scheme == "http" || scheme == "ws")) {
		return false
	}
	return a.hosts.match(u.Hostname())
}

// Store returns the token store in use.
func (a *Access) Store() TokenStore { return a.store }

// SignOut forgets the stored token for host.
func (a *Access) SignOut(host string) { a.store.Remove(normalizeHost(host)) }

// Transport wraps base (http.DefaultTransport when nil). Credentials are
// added per request inside the transport, so when http.Client follows a
// redirect to another host, nothing this package added goes with it.
// Headers you set on the request yourself are copied by http.Client as usual.
func (a *Access) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{a: a, base: base}
}

// Client returns a shallow copy of c (a zero http.Client when nil) whose
// Transport is wrapped with Transport.
func (a *Access) Client(c *http.Client) *http.Client {
	var cp http.Client
	if c != nil {
		cp = *c
	}
	cp.Transport = a.Transport(cp.Transport)
	return &cp
}

// Header returns the headers a request to u would get, for clients this
// package can't wrap: a WebSocket dialer, a media player, a download tool.
// It is empty when u isn't covered by Applies. A stored token inside
// ExpirySkew is left out, and one within two seconds of exp is also dropped. Pass includeServiceToken false to leave the service
// token out.
//
// Once handed out, these headers are yours to protect. A client that copies
// headers onto redirects can send them to another host.
func (a *Access) Header(u *url.URL, includeServiceToken bool) (http.Header, error) {
	h := http.Header{}
	if !a.Applies(u) {
		return h, nil
	}
	req := &http.Request{Method: http.MethodGet, URL: u, Header: http.Header{}}
	if !includeServiceToken {
		// Placeholders stop prepare from looking a service token up.
		req.Header.Set(HeaderClientID, "-")
	}
	p, err := a.prepare(req, nil)
	if err != nil {
		return nil, err
	}
	keys := []string{HeaderClientID, HeaderClientSecret, HeaderToken, "Cookie"}
	if p.serviceHeader != "" {
		keys = append(keys, p.serviceHeader)
	}
	for _, k := range keys {
		if !includeServiceToken && (k == HeaderClientID || k == HeaderClientSecret) {
			continue
		}
		if v := p.req.Header.Values(k); len(v) > 0 {
			h[http.CanonicalHeaderKey(k)] = v
		}
	}
	return h, nil
}

func (a *Access) String() string {
	st := "none"
	if a.serviceTokens != nil {
		st = "configured"
	}
	return fmt.Sprintf("cfaccess.Access{Hosts: %s, ServiceTokens: %s, Login: %t}", a.hosts, st, a.login != nil)
}

type prepared struct {
	req            *http.Request
	host           string
	sentService    bool
	serviceHeader  string // the single header the service token went in, if any
	sentToken      *Token
	droppedExpired bool
}

// prepare returns a copy of req with credentials added. req must be covered
// by Applies.
// retryTok is set on the retry after a sign-in: it is the token runLogin
// returned, sent instead of the stored one (another request may have removed
// that meanwhile), and it replaces a CF_Authorization cookie already on the
// request.
func (a *Access) prepare(req *http.Request, retryTok *Token) (*prepared, error) {
	r := req.Clone(req.Context())
	if r.Header == nil {
		r.Header = http.Header{}
	}
	p := &prepared{req: r, host: normalizeHost(req.URL.Hostname())}
	if a.serviceTokens != nil && r.Header.Get(HeaderClientID) == "" && r.Header.Get(HeaderClientSecret) == "" {
		if tok, ok := a.serviceTokens(p.host); ok {
			if err := tok.Validate(); err != nil {
				return nil, err
			}
			if tok.HeaderName == "" {
				r.Header.Set(HeaderClientID, tok.ClientID)
				r.Header.Set(HeaderClientSecret, tok.ClientSecret)
				p.sentService = true
			} else if vs := r.Header.Values(tok.HeaderName); len(vs) == 0 {
				r.Header.Set(tok.HeaderName, tok.HeaderValue())
				p.sentService = true
				p.serviceHeader = tok.HeaderName
			} else if carriesServiceToken(vs) {
				// The caller sent their own single-header service token.
				p.sentService = true
			}
		}
	}
	t := retryTok
	if t == nil {
		t = a.store.Get(p.host)
	}
	if t != nil {
		switch {
		case t.Expired(a.now(), a.retrySkew):
			a.removeIfSame(p.host, t)
			p.droppedExpired = true
		case retryTok == nil && t.Expired(a.now(), a.skew):
			// Inside ExpirySkew: not sent, but kept for runLogin and the
			// retry (see Config.ExpirySkew).
			p.droppedExpired = true
		default:
			if a.attachToken(r, t, retryTok != nil) {
				p.sentToken = t
			}
		}
	}
	return p, nil
}

// maxRetrySkew caps the skew that decides when a stored token leaves the
// store, when runLogin stops reusing it, and whether the retry sends it.
const maxRetrySkew = 2 * time.Second

func (a *Access) attachToken(r *http.Request, t *Token, force bool) bool {
	switch a.placement {
	case PlaceCookie:
		existing := strings.Join(r.Header.Values("Cookie"), "; ")
		if TokenFromCookieHeader(existing) != nil {
			if !force {
				return false
			}
			existing = withoutCookie(existing, CookieName)
		}
		c := CookieName + "=" + t.jwt
		if strings.TrimSpace(existing) != "" {
			c = existing + "; " + c
		}
		r.Header.Set("Cookie", c)
	default:
		if r.Header.Get(HeaderToken) != "" {
			return false
		}
		r.Header.Set(HeaderToken, t.jwt)
	}
	return true
}

func withoutCookie(header, name string) string {
	var keep []string
	for _, part := range strings.Split(header, ";") {
		n, _, _ := strings.Cut(part, "=")
		if strings.TrimSpace(n) == name || strings.TrimSpace(part) == "" {
			continue
		}
		keep = append(keep, strings.TrimSpace(part))
	}
	return strings.Join(keep, "; ")
}

func (a *Access) removeIfSame(host string, t *Token) {
	if m, ok := a.store.(*MemoryStore); ok {
		m.removeIf(host, t)
		return
	}
	if cur := a.store.Get(host); cur != nil && cur.jwt == t.jwt {
		a.store.Remove(host)
	}
}

// examine saves a CF_Authorization cookie from resp and returns an *Error
// when resp is an Access challenge.
func (a *Access) examine(p *prepared, resp *http.Response) error {
	if a.captureCookie {
		for _, c := range resp.Cookies() {
			if c.Name != CookieName {
				continue
			}
			if c.Value == "" || c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(a.now())) {
				a.store.Remove(p.host)
				continue
			}
			if t := jwtLike(c.Value); t != nil && !t.Expired(a.now(), a.skew) {
				a.store.Put(p.host, t)
			}
		}
	}
	if resp.Request == nil {
		resp.Request = p.req
	}
	ch := a.detect(resp)
	if ch == nil {
		return nil
	}
	var reason Reason
	switch {
	case p.sentService:
		reason = ServiceTokenRejected
	case ch.Reason == Denied:
		reason = Denied
	case p.droppedExpired:
		reason = TokenExpired
	default:
		reason = LoginRequired
	}
	if p.sentToken != nil && reason == LoginRequired {
		// The edge no longer takes this token (revoked, or expired by its
		// clock), so forget it.
		a.removeIfSame(p.host, p.sentToken)
	}
	out := ch.withReason(reason)
	// The store, the sign-in lock and LoginFunc all key on this host, so a
	// custom Detector can't move them.
	out.Host = p.host
	if out.URL == nil {
		out.URL = p.req.URL
	}
	return &Error{Challenge: out}
}

// runLogin calls the LoginFunc unless another call already stored a token
// for the host while this one waited. It returns the token for the retry: the
// one found or stored, or the store's token if the LoginFunc saved its own.
func (a *Access) runLogin(ctx context.Context, c *Challenge) (*Token, error) {
	v, _ := a.locks.LoadOrStore(c.Host, make(chan struct{}, 1))
	lock := v.(chan struct{})
	select {
	case lock <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-lock }()
	// retrySkew, not skew: a token inside ExpirySkew is still the one a
	// sign-in would hand back (see Config.ExpirySkew).
	if t := a.store.Get(c.Host); t != nil && !t.Expired(a.now(), a.retrySkew) {
		return t, nil
	}
	t, err := a.login(ctx, c)
	if err != nil {
		return nil, err
	}
	if t != nil {
		a.store.Put(c.Host, t)
		return t, nil
	}
	return a.store.Get(c.Host), nil
}

type transport struct {
	a    *Access
	base http.RoundTripper
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !t.a.Applies(req.URL) || hostOverridden(req) {
		return t.base.RoundTrip(req)
	}
	resp, err := t.once(req, nil)
	var aerr *Error
	if err == nil || t.a.login == nil || !errors.As(err, &aerr) || !aerr.Challenge.LoginFixable() {
		return resp, err
	}
	replayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	if !replayable {
		return nil, err
	}
	tok, lerr := t.a.runLogin(req.Context(), aerr.Challenge)
	if lerr != nil {
		aerr.LoginErr = lerr
		return nil, aerr
	}
	retry := req.Clone(req.Context())
	if req.GetBody != nil && req.Body != nil && req.Body != http.NoBody {
		body, gerr := req.GetBody()
		if gerr != nil {
			return nil, gerr
		}
		retry.Body = body
	}
	return t.once(retry, tok)
}

// hostOverridden reports a req.Host that names a different host than the
// URL. Credentials follow the URL, so such a request gets none.
func hostOverridden(req *http.Request) bool {
	if req.Host == "" {
		return false
	}
	h := req.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return normalizeHost(strings.Trim(h, "[]")) != normalizeHost(req.URL.Hostname())
}

func (t *transport) once(req *http.Request, retryTok *Token) (*http.Response, error) {
	p, err := t.a.prepare(req, retryTok)
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	resp, err := t.base.RoundTrip(p.req)
	if err != nil {
		return nil, err
	}
	if err := t.a.examine(p, resp); err != nil {
		io.CopyN(io.Discard, resp.Body, 64<<10)
		resp.Body.Close()
		return nil, err
	}
	return resp, nil
}

// CloseIdleConnections passes through to the base transport.
func (t *transport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}
