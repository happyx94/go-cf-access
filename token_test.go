// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHostMatcher(t *testing.T) {
	m, err := newHostMatcher([]string{"App.Example.com.", "*.lab.example.org", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	yes := []string{"app.example.com", "APP.EXAMPLE.COM", "app.example.com.", "a.lab.example.org", "x.y.lab.example.org", "10.0.0.5"}
	no := []string{"", "example.com", "evil-app.example.com", "app.example.com.evil.net", "lab.example.org", "xlab.example.org", "10.0.0.50"}
	for _, h := range yes {
		if !m.match(h) {
			t.Errorf("%q should match", h)
		}
	}
	for _, h := range no {
		if m.match(h) {
			t.Errorf("%q should not match", h)
		}
	}
	for _, bad := range []string{"", " ", "a/b", "*.", "*", "**.example.com", "a.*.example.com", "*.com", "user@host", "[::1]", ".example.com", "a..b"} {
		if _, err := normalizePattern(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestParseToken(t *testing.T) {
	jwt := makeJWT(t, map[string]any{"exp": 1798500000.5, "iat": 1798490000, "email": "a@example.com"})
	tok, err := ParseToken(" " + jwt + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if tok.JWT() != jwt || tok.Email() != "a@example.com" {
		t.Fatalf("got %v", tok)
	}
	if want := time.Unix(1798500000, 5e8).UTC(); !tok.ExpiresAt().Equal(want) {
		t.Fatalf("exp %v, want %v", tok.ExpiresAt(), want)
	}
	if tok.IssuedAt().Unix() != 1798490000 {
		t.Fatalf("iat %v", tok.IssuedAt())
	}
	exp := tok.ExpiresAt()
	if tok.Expired(exp.Add(-31*time.Second), DefaultExpirySkew) {
		t.Fatal("expired too early")
	}
	if !tok.Expired(exp.Add(-30*time.Second), DefaultExpirySkew) {
		t.Fatal("skew not applied")
	}

	opaque, err := ParseToken("not-a-jwt")
	if err != nil || !opaque.ExpiresAt().IsZero() || opaque.Expired(time.Now().Add(1e6*time.Hour), 0) {
		t.Fatalf("opaque token: %v %v", opaque, err)
	}
	for _, bad := range []string{"", "a b", "a;b", "a,b", "caf\u00e9"} {
		if _, err := ParseToken(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
	weird := makeJWT(t, map[string]any{"exp": "soon"})
	if w, _ := ParseToken(weird); !w.ExpiresAt().IsZero() {
		t.Fatal("non-numeric exp should be ignored")
	}
	if s := tok.String(); strings.Contains(s, jwt) || !strings.Contains(s, Mask) {
		t.Fatalf("String: %s", s)
	}
	if s := fmt.Sprintf("%v %+v", *tok, struct{ T Token }{*tok}); strings.Contains(s, jwt) {
		t.Fatalf("value print leaked: %s", s)
	}
}

func TestTokenFromCookieHeader(t *testing.T) {
	jwt := makeJWT(t, map[string]any{"exp": 2000000000})
	if tok := TokenFromCookieHeader("a=1; CF_Authorization=" + jwt + "; b=2"); tok == nil || tok.JWT() != jwt {
		t.Fatal("not found")
	}
	if tok := TokenFromCookieHeader(`CF_Authorization="` + jwt + `"`); tok == nil {
		t.Fatal("quoted value not read")
	}
	for _, h := range []string{"", "a=1", "CF_Authorization=", "CF_Authorization=abc", "XCF_Authorization=" + jwt} {
		if TokenFromCookieHeader(h) != nil {
			t.Errorf("%q should give nil", h)
		}
	}
}

func TestServiceTokenFromEnv(t *testing.T) {
	t.Setenv(EnvClientID, " id.access\n")
	t.Setenv(EnvClientSecret, "")
	if _, ok := ServiceTokenFromEnv(); ok {
		t.Fatal("half-set env should give ok=false")
	}
	t.Setenv(EnvClientSecret, "sec\n")
	tok, ok := ServiceTokenFromEnv()
	if !ok || tok.ClientID != "id.access" || tok.ClientSecret != "sec" || tok.Validate() != nil {
		t.Fatalf("got %v %v", tok, ok)
	}
}

func TestRedactURL(t *testing.T) {
	u, _ := url.Parse("https://user:pw@team.cloudflareaccess.com/cdn-cgi/access/login/x?kid=1&redirect_url=%2Fa&flag#frag")
	got := RedactURL(u)
	want := "https://user:" + Mask + "@team.cloudflareaccess.com/cdn-cgi/access/login/x?kid=" + Mask + "&redirect_url=" + Mask + "&" + Mask
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if u.RawQuery != "kid=1&redirect_url=%2Fa&flag" || u.Fragment != "frag" {
		t.Fatal("input modified")
	}
	if RedactURL(nil) != "" {
		t.Fatal("nil")
	}
}

func TestRedactHeader(t *testing.T) {
	h := http.Header{}
	h.Set(HeaderClientID, "id")
	h.Set(HeaderClientSecret, "secret")
	h.Set(HeaderToken, "jwt")
	h.Add("Cookie", "a=b")
	r := RedactHeader(h)
	if r.Get(HeaderClientID) != "id" || r.Get(HeaderClientSecret) != Mask || r.Get(HeaderToken) != Mask || r.Get("Cookie") != Mask {
		t.Fatalf("got %v", r)
	}
	if h.Get(HeaderClientSecret) != "secret" {
		t.Fatal("input modified")
	}
}

func TestIsLoginURL(t *testing.T) {
	for s, want := range map[string]bool{
		"https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com": true,
		"https://team.cloudflareaccess.org/x":                                    true,
		"https://app.example.com/cdn-cgi/access/login/app.example.com?kid=1":     true,
		"https://app.example.com/cdn-cgi/access/logout":                          false,
		"https://cloudflareaccess.com.evil.net/":                                 false,
		"https://app.example.com/login":                                          false,
	} {
		u, _ := url.Parse(s)
		if IsLoginURL(u) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
}

func TestReasonAndErrorText(t *testing.T) {
	u, _ := url.Parse("https://notes.example.com/a?token=x")
	e := &Error{Challenge: &Challenge{Host: "notes.example.com", URL: u, Reason: ServiceTokenRejected, StatusCode: 302}}
	if !strings.Contains(e.Error(), "service token rejected") || strings.Contains(e.Error(), "token=x") {
		t.Fatalf("message: %s", e.Error())
	}
	if Reason(99).String() != "Reason(99)" {
		t.Fatal("unknown reason")
	}
}

func TestTokenFilter(t *testing.T) {
	jwt := makeJWT(t, map[string]any{"exp": 2000000000})
	var out strings.Builder
	f := &tokenFilter{w: &out}
	f.Write([]byte("token=\"" + jwt + "\",\nlast " + jwt[:10]))
	f.Write([]byte(jwt[10:]))
	f.flush()
	if strings.Contains(out.String(), jwt) || out.String() != "token=\""+Mask+"\",\nlast "+Mask {
		t.Fatalf("got %q", out.String())
	}
}
