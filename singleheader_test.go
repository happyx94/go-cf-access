// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestServiceTokenSingleHeader(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://files.example.org/blob", http.StatusFound)
	})
	e.handle("files.example.org", ok("blob"))
	tok := svc
	tok.HeaderName = "X-Service-Auth"
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, ServiceToken: &tok})
	if body, err := get(t, c, "https://notes.example.com/download"); err != nil || body != "blob" {
		t.Fatalf("got %q, %v", body, err)
	}
	h := e.requests("notes.example.com")[0]
	var got map[string]string
	if err := json.Unmarshal([]byte(h.Get("X-Service-Auth")), &got); err != nil {
		t.Fatal(err)
	}
	if got["cf-access-client-id"] != svc.ClientID || got["cf-access-client-secret"] != svc.ClientSecret || len(got) != 2 {
		t.Fatal("single header has the wrong value")
	}
	if h.Get(HeaderClientID) != "" || h.Get(HeaderClientSecret) != "" {
		t.Fatal("pair headers sent too")
	}
	if v := e.requests("files.example.org")[0].Get("X-Service-Auth"); v != "" {
		t.Fatal("single header followed a redirect to another host")
	}
	if h.Get("X-Service-Auth") != tok.HeaderValue() {
		t.Fatal("HeaderValue differs from what was sent")
	}
	if r := RedactHeader(h); r.Get("X-Service-Auth") != Mask {
		t.Fatal("RedactHeader left the single header value")
	}
	if s := tok.String(); !strings.Contains(s, "HeaderName: X-Service-Auth") || strings.Contains(s, svc.ClientSecret) {
		t.Fatalf("String: %s", s)
	}
}

func TestSingleHeaderAuthorizationAndCallerWins(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", ok("ok"))
	tok := svc
	tok.HeaderName = "authorization"
	_, c := e.client(t, Config{ServiceTokens: []HostServiceToken{{Host: "notes.example.com", Token: tok}}})
	if _, err := get(t, c, "https://notes.example.com/"); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://notes.example.com/", nil)
	req.Header.Set("Authorization", "Bearer mine")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	seen := e.requests("notes.example.com")
	if !strings.Contains(seen[0].Get("Authorization"), `"cf-access-client-id":"`+svc.ClientID+`"`) {
		t.Fatal("token not sent in Authorization")
	}
	if seen[1].Get("Authorization") != "Bearer mine" {
		t.Fatal("caller's Authorization replaced")
	}
}

func TestSingleHeaderRejected(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("notes.example.com", loginRedirect)
	tok := svc
	tok.HeaderName = "Authorization"
	_, c := e.client(t, Config{Hosts: []string{"notes.example.com"}, ServiceToken: &tok})
	_, err := get(t, c, "https://notes.example.com/")
	var ae *Error
	if !errors.As(err, &ae) || ae.Challenge.Reason != ServiceTokenRejected {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), svc.ClientSecret) {
		t.Fatal("secret in error")
	}
}

func TestSingleHeaderHelperAndValidation(t *testing.T) {
	tok := svc
	tok.HeaderName = "X-Service-Auth"
	a, err := New(Config{Hosts: []string{"files.example.com"}, ServiceToken: &tok})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://files.example.com/")
	h, _ := a.Header(u, true)
	if h.Get("X-Service-Auth") != tok.HeaderValue() || h.Get(HeaderClientID) != "" {
		t.Fatalf("got %v", RedactHeader(h))
	}
	if h, _ := a.Header(u, false); h.Get("X-Service-Auth") != "" {
		t.Fatal("service token in headers with includeServiceToken false")
	}
	for _, name := range []string{"bad header", "X:Y", "Cookie", "cf-access-token", "CF-Access-Client-Secret", "host", "X-Ü", "Proxy-Authorization", "proxy-foo", "Sec-Fetch-Mode", "CF-Connecting-IP", "Origin", "TE"} {
		bad := svc
		bad.HeaderName = name
		if bad.Validate() == nil {
			t.Errorf("%q accepted", name)
		}
		if _, err := New(Config{Hosts: []string{"a.example.com"}, ServiceToken: &bad}); err == nil {
			t.Errorf("New accepted %q", name)
		}
	}
	odd := ServiceToken{ClientID: "a<b>.access", ClientSecret: "s&t"}
	if v := odd.HeaderValue(); v != `{"cf-access-client-id":"a<b>.access","cf-access-client-secret":"s&t"}` {
		t.Fatalf("HeaderValue: %s", v)
	}
}

func TestSingleHeaderRedirectsAndCallerValues(t *testing.T) {
	e := newFakeEdge(t)
	e.handle("a.example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		http.Redirect(w, r, "https://b.example.com/", http.StatusFound)
	})
	e.handle("b.example.com", ok("b"))
	tok := svc
	tok.HeaderName = "X-Service-Auth"
	other := ServiceToken{ClientID: "other.access", ClientSecret: "othersecret"}
	_, c := e.client(t, Config{ServiceTokens: []HostServiceToken{
		{Host: "a.example.com", Token: tok},
		{Host: "b.example.com", Token: other},
	}})
	if body, err := get(t, c, "https://a.example.com/start"); err != nil || body != "b" {
		t.Fatalf("got %q, %v", body, err)
	}
	a := e.requests("a.example.com")
	if len(a) != 2 || a[1].Get("X-Service-Auth") != tok.HeaderValue() {
		t.Fatal("same-host redirect did not send the single header again")
	}
	b := e.requests("b.example.com")[0]
	if b.Get("X-Service-Auth") != "" || b.Get(HeaderClientID) != "other.access" {
		t.Fatalf("second host got %v", RedactHeader(b))
	}

	// A caller-set pair wins over a single-header token.
	e2 := newFakeEdge(t)
	e2.handle("notes.example.com", ok("ok"))
	_, c2 := e2.client(t, Config{Hosts: []string{"notes.example.com"}, ServiceToken: &tok})
	req, _ := http.NewRequest("GET", "https://notes.example.com/", nil)
	req.Header.Set(HeaderClientID, "mine.access")
	req.Header.Set(HeaderClientSecret, "mine")
	resp, err := c2.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if e2.requests("notes.example.com")[0].Get("X-Service-Auth") != "" {
		t.Fatal("single header added next to the caller's pair")
	}

	// A caller-set single-header token that Access refuses is a rejection, not a login.
	e3 := newFakeEdge(t)
	e3.handle("notes.example.com", loginRedirect)
	ran := false
	auth := svc
	auth.HeaderName = "Authorization"
	_, c3 := e3.client(t, Config{Hosts: []string{"notes.example.com"}, ServiceToken: &auth,
		Login: func(context.Context, *Challenge) (*Token, error) { ran = true; return nil, errors.New("no") }})
	req, _ = http.NewRequest("GET", "https://notes.example.com/", nil)
	req.Header.Set("Authorization", auth.HeaderValue())
	_, err = c3.Do(req)
	var ae *Error
	if !errors.As(err, &ae) || ae.Challenge.Reason != ServiceTokenRejected || ran {
		t.Fatalf("got %v, login ran %v", err, ran)
	}

	if r := RedactHeader(http.Header{"X-A": {`{"CF-Access-Client-Secret":"x"}`}}); r.Get("X-A") != Mask {
		t.Fatal("mixed-case value not masked")
	}
}
