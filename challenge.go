// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Reason says why Cloudflare Access stopped a request.
type Reason int

const (
	// LoginRequired: no usable credential. Access redirected to its login page
	// or answered 401 (missing or invalid token).
	LoginRequired Reason = iota + 1
	// TokenExpired: the stored token had expired and was dropped. Sign in again.
	TokenExpired
	// ServiceTokenRejected: a service token was sent and Access still refused
	// it (wrong, revoked or expired, or not in a Service Auth policy).
	ServiceTokenRejected
	// Denied: Access answered 403. The identity isn't allowed by the
	// application's policy. A stored token is kept, since signing in again
	// as the same user won't help.
	Denied
)

func (r Reason) String() string {
	switch r {
	case LoginRequired:
		return "login required"
	case TokenExpired:
		return "token expired"
	case ServiceTokenRejected:
		return "service token rejected"
	case Denied:
		return "denied"
	}
	return fmt.Sprintf("Reason(%d)", int(r))
}

// Challenge is a Cloudflare Access answer to a request on a protected host.
type Challenge struct {
	// Host is the protected host, in lower case.
	Host string
	// URL is the request URL that was stopped. Opening it in a browser starts
	// the sign-in and lands back on the app.
	URL *url.URL
	// LoginURL is where Access redirected to
	// (https://<team>.cloudflareaccess.com/cdn-cgi/access/login/... or
	// https://<host>/cdn-cgi/access/login/...). Nil for a 401 or 403.
	LoginURL *url.URL
	Reason   Reason
	// StatusCode is the HTTP status Access answered with.
	StatusCode int
	// Ray is the CF-Ray header, useful when asking Cloudflare support.
	Ray string
}

// LoginFixable reports whether signing in can fix this challenge.
func (c *Challenge) LoginFixable() bool {
	return c.Reason == LoginRequired || c.Reason == TokenExpired
}

// String describes the challenge with query values masked.
func (c *Challenge) String() string {
	login := "none"
	if c.LoginURL != nil {
		login = RedactURL(c.LoginURL)
	}
	u := ""
	if c.URL != nil {
		u = RedactURL(c.URL)
	}
	return fmt.Sprintf("Challenge{Host: %s, Reason: %s, Status: %d, URL: %s, LoginURL: %s, Ray: %s}",
		c.Host, c.Reason, c.StatusCode, u, login, c.Ray)
}

func (c *Challenge) withReason(r Reason) *Challenge {
	cp := *c
	cp.Reason = r
	return &cp
}

// Sentinel errors for errors.Is. An *Error matches one of them, decided by
// its Challenge.
var (
	// ErrLoginRequired matches challenges a sign-in can fix
	// (LoginRequired, TokenExpired).
	ErrLoginRequired = errors.New("cfaccess: sign-in required")
	// ErrDenied matches the rest (ServiceTokenRejected, Denied).
	ErrDenied = errors.New("cfaccess: access denied")
)

// Error is returned from the transport, wrapped in a *url.Error by
// http.Client, when Cloudflare Access stops a request. Use errors.As to get
// the Challenge, or errors.Is with ErrLoginRequired / ErrDenied.
// Messages never contain credentials.
type Error struct {
	Challenge *Challenge
	// LoginErr is what your LoginFunc returned, when one ran and failed.
	LoginErr error
}

func (e *Error) Error() string {
	c := e.Challenge
	if c == nil {
		return "cfaccess: Cloudflare Access challenge"
	}
	var msg string
	if c.LoginFixable() {
		msg = fmt.Sprintf("cfaccess: Cloudflare Access sign-in required for %s (%s)", c.Host, c.Reason)
	} else {
		msg = fmt.Sprintf("cfaccess: Cloudflare Access denied the request to %s (%s, HTTP %d)", c.Host, c.Reason, c.StatusCode)
	}
	if e.LoginErr != nil {
		msg += ": sign-in failed: " + e.LoginErr.Error()
	}
	return msg
}

// Is matches ErrLoginRequired or ErrDenied.
func (e *Error) Is(target error) bool {
	if e.Challenge == nil {
		return false
	}
	switch target {
	case ErrLoginRequired:
		return e.Challenge.LoginFixable()
	case ErrDenied:
		return !e.Challenge.LoginFixable()
	}
	return false
}

// Unwrap returns LoginErr.
func (e *Error) Unwrap() error { return e.LoginErr }

// Detector decides whether a response is a Cloudflare Access challenge. It
// returns nil for a normal response. The transport refines the Reason based
// on what it sent. A Detector may read the body only if it puts back a body
// that reads the same bytes.
type Detector func(resp *http.Response) *Challenge

// DefaultDetector is the Detector used unless Config.Detector is set:
//
//   - A 3xx whose Location points at *.cloudflareaccess.com (or .org) or at a
//     /cdn-cgi/access/login path is a login redirect. This is the check
//     cloudflared itself makes.
//   - A 401 or 403 counts only when it came from Cloudflare's edge (a CF-Ray
//     header or Server: cloudflare) and looks like Access wrote it: a
//     WWW-Authenticate header naming cloudflare-access or cloudflareaccess.com,
//     an HTML page titled "Cloudflare Access", or a JSON body with both ray_id
//     and aud, or a cloudflare-access-protected-resource metadata URL.
//
// An Access 401 means a missing or invalid token (LoginRequired), and an
// Access 403 means the policy said no (Denied). Anything else, including your
// own server's 401 or 403 passed through Cloudflare, is left alone.
func DefaultDetector(resp *http.Response) *Challenge {
	req := resp.Request
	if req == nil || req.URL == nil {
		return nil
	}
	code := resp.StatusCode
	if code >= 300 && code <= 399 {
		loc := resp.Header.Get("Location")
		if loc == "" {
			return nil
		}
		target, err := req.URL.Parse(loc)
		if err != nil || !IsLoginURL(target) {
			return nil
		}
		return &Challenge{Host: normalizeHost(req.URL.Hostname()), URL: req.URL, LoginURL: target,
			Reason: LoginRequired, StatusCode: code, Ray: resp.Header.Get("Cf-Ray")}
	}
	if (code == http.StatusUnauthorized || code == http.StatusForbidden) && IsAccessResponse(resp) {
		reason := Denied
		if code == http.StatusUnauthorized {
			reason = LoginRequired
		}
		return &Challenge{Host: normalizeHost(req.URL.Hostname()), URL: req.URL,
			Reason: reason, StatusCode: code, Ray: resp.Header.Get("Cf-Ray")}
	}
	return nil
}

// IsLoginURL reports whether u is a Cloudflare Access login page:
// https://<team>.cloudflareaccess.com/... (or .org) or any
// /cdn-cgi/access/login path.
func IsLoginURL(u *url.URL) bool {
	h := normalizeHost(u.Hostname())
	if strings.HasSuffix(h, ".cloudflareaccess.com") || strings.HasSuffix(h, ".cloudflareaccess.org") {
		return true
	}
	return strings.HasPrefix(u.EscapedPath(), "/cdn-cgi/access/login")
}

const peekBytes = 16 << 10

var (
	titleRe = regexp.MustCompile(`(?i)<title[^>]*>([^<]*)</title>`)
	rayIDRe = regexp.MustCompile(`"ray_id"\s*:`)
	audRe   = regexp.MustCompile(`"aud"\s*:`)
)

// IsAccessResponse reports whether a 401 or 403 response was written by
// Cloudflare Access rather than passed through from your server. See
// DefaultDetector for the rules. It may read up to 16 KB of the body; when it
// does, it replaces resp.Body with one that still returns every byte.
func IsAccessResponse(resp *http.Response) bool {
	if resp.Header.Get("Cf-Ray") == "" && !strings.EqualFold(resp.Header.Get("Server"), "cloudflare") {
		return false
	}
	for _, v := range resp.Header.Values("Www-Authenticate") {
		l := strings.ToLower(v)
		if strings.Contains(l, "cloudflare-access") || strings.Contains(l, "cloudflareaccess.com") {
			return true
		}
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return false
	}
	isJSON := mt == "application/json" || strings.HasSuffix(mt, "+json")
	isHTML := mt == "text/html" || mt == "application/xhtml+xml"
	if (!isJSON && !isHTML) || resp.Body == nil || resp.Body == http.NoBody {
		return false
	}
	snippet := peekBody(resp, peekBytes)
	if isJSON {
		return (rayIDRe.Match(snippet) && audRe.Match(snippet)) ||
			bytes.Contains(snippet, []byte("cloudflare-access-protected-resource"))
	}
	m := titleRe.FindSubmatch(snippet)
	return m != nil && bytes.Contains(bytes.ToLower(m[1]), []byte("cloudflare access"))
}

// peekBody reads up to n bytes and puts them back in front of the body.
func peekBody(resp *http.Response, n int64) []byte {
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, n))
	resp.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf), resp.Body), closer: resp.Body}
	return buf
}

type replayBody struct {
	io.Reader
	closer io.Closer
}

func (b *replayBody) Close() error { return b.closer.Close() }
