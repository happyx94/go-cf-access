// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cfaccess

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// liveJWT expires an hour from the real clock, since LoginFunc checks
// expiry with time.Now.
func liveJWT(t *testing.T) string {
	return makeJWT(t, map[string]any{"exp": time.Now().Add(time.Hour).Unix(), "email": "a@example.com"})
}

// fakeCloudflared writes a shell script that behaves like the parts of
// cloudflared this package calls. `access login` saves a token and prints it
// the way cloudflared does; `access token` prints it, or fails like
// cloudflared when there is none.
func fakeCloudflared(t *testing.T, jwt string) (path, dir string) {
	t.Helper()
	dir = t.TempDir()
	path = filepath.Join(dir, "cloudflared")
	script := `#!/bin/sh
dir=$(dirname "$0")
echo "$@" >> "$dir/calls"
case "$1 $2" in
"access token")
  case "$3" in -app=https://*) ;; *) echo "bad app flag: $3" >&2; exit 2;; esac
  if [ -f "$dir/token" ]; then cat "$dir/token"; exit 0; fi
  echo "Unable to find token for provided application. Please run login command to generate token." >&2
  exit 1;;
"access login")
  echo "A browser window should have opened at the following URL:" >&2
  echo "https://team.cloudflareaccess.com/cdn-cgi/access/cli?redirect_url=x" >&2
  printf '%s' "` + jwt + `" > "$dir/token"
  printf 'Successfully fetched your token:\n\n%s\n\n' "` + jwt + `"
  exit 0;;
esac
echo "unknown command" >&2
exit 2
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, dir
}

func TestCloudflaredToken(t *testing.T) {
	jwt := liveJWT(t)
	path, dir := fakeCloudflared(t, jwt)
	cf := Cloudflared{Path: path}
	_, err := cf.Token(context.Background(), "https://notes.example.com")
	if !errors.Is(err, ErrNoCloudflaredToken) || !strings.Contains(err.Error(), "Unable to find token") {
		t.Fatalf("got %v", err)
	}
	os.WriteFile(filepath.Join(dir, "token"), []byte(jwt+"\n"), 0o600)
	tok, err := cf.Token(context.Background(), "https://notes.example.com")
	if err != nil || tok.JWT() != jwt {
		t.Fatalf("got %v, %v", tok, err)
	}
	for _, bad := range []string{"", "-app=x", "notes.example.com", "ftp://x"} {
		if _, err := cf.Token(context.Background(), bad); err == nil || errors.Is(err, ErrNoCloudflaredToken) {
			t.Errorf("%q: want a URL error, got %v", bad, err)
		}
	}
}

func TestCloudflaredLoginKeepsTokenOffOutput(t *testing.T) {
	jwt := liveJWT(t)
	path, _ := fakeCloudflared(t, jwt)
	var out bytes.Buffer
	cf := Cloudflared{Path: path, Output: &out}
	if err := cf.Login(context.Background(), "https://notes.example.com"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), jwt) {
		t.Fatal("token written to Output")
	}
	if !strings.Contains(out.String(), "cdn-cgi/access/cli") {
		t.Fatalf("sign-in URL not shown: %q", out.String())
	}
}

func TestCloudflaredLoginFunc(t *testing.T) {
	jwt := liveJWT(t)
	path, dir := fakeCloudflared(t, jwt)
	cf := Cloudflared{Path: path}
	store := NewMemoryStore()
	u, _ := url.Parse("https://notes.example.com:8443/api?x=1")
	ch := &Challenge{Host: "notes.example.com", URL: u, Reason: LoginRequired}
	login := func(ctx context.Context, ch *Challenge) error {
		tok, err := cf.LoginFunc()(ctx, ch)
		if err == nil {
			store.Put(ch.Host, tok)
		}
		return err
	}
	if err := login(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	if got := store.Get("notes.example.com"); got == nil || got.JWT() != jwt {
		t.Fatal("token not stored")
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	want := "access token -app=https://notes.example.com:8443\naccess login https://notes.example.com:8443\naccess token -app=https://notes.example.com:8443\n"
	if string(calls) != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", calls, want)
	}
	// A second sign-in reuses the saved token without opening a browser.
	store.Clear()
	os.Remove(filepath.Join(dir, "calls"))
	if err := login(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	calls, _ = os.ReadFile(filepath.Join(dir, "calls"))
	if string(calls) != "access token -app=https://notes.example.com:8443\n" {
		t.Fatalf("calls: %s", calls)
	}
}

func TestCloudflaredMissingBinary(t *testing.T) {
	cf := Cloudflared{Path: filepath.Join(t.TempDir(), "nope")}
	_, err := cf.Token(context.Background(), "https://notes.example.com")
	if err == nil || errors.Is(err, ErrNoCloudflaredToken) {
		t.Fatalf("got %v", err)
	}
	if _, err := cf.LoginFunc()(context.Background(), &Challenge{Host: "a.example.com", URL: &url.URL{Scheme: "https", Host: "a.example.com"}}); err == nil {
		t.Fatal("want an error")
	}
}
