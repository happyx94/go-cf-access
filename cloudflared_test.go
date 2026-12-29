// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

// fakeCloudflared returns a fake cloudflared that behaves like the parts of
// the real one this package calls: `access login` saves a token and prints it
// the way cloudflared does; `access token` prints it, or fails like
// cloudflared when there is none. The fake is this test binary itself (see
// TestMain), so it runs the same way on Windows as on Unix. The env vars it
// sets keep these tests from using t.Parallel.
func fakeCloudflared(t *testing.T, jwt string) (path, dir string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	t.Setenv(fakeDirEnv, dir)
	t.Setenv(fakeJWTEnv, jwt)
	// Under -cover the child would warn on stderr about GOCOVERDIR, and Token
	// reports the last stderr line.
	t.Setenv("GOCOVERDIR", t.TempDir())
	return exe, dir
}

const (
	fakeDirEnv = "CFACCESS_FAKE_CLOUDFLARED_DIR"
	fakeJWTEnv = "CFACCESS_FAKE_CLOUDFLARED_JWT"
)

func TestMain(m *testing.M) {
	// Only the fake's own child processes have this set (t.Setenv in the
	// parent), so a run with it never runs the tests again.
	if dir := os.Getenv(fakeDirEnv); dir != "" {
		os.Exit(runFakeCloudflared(dir, os.Getenv(fakeJWTEnv), os.Args[1:]))
	}
	os.Exit(m.Run())
}

func runFakeCloudflared(dir, jwt string, args []string) int {
	f, err := os.OpenFile(filepath.Join(dir, "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	fmt.Fprintln(f, strings.Join(args, " "))
	f.Close()
	tokenFile := filepath.Join(dir, "token")
	switch {
	case len(args) == 3 && args[0] == "access" && args[1] == "token":
		if !strings.HasPrefix(args[2], "-app=https://") {
			fmt.Fprintln(os.Stderr, "bad app flag: "+args[2])
			return 2
		}
		if b, err := os.ReadFile(tokenFile); err == nil {
			os.Stdout.Write(b)
			return 0
		}
		fmt.Fprintln(os.Stderr, "Unable to find token for provided application. Please run login command to generate token.")
		return 1
	case len(args) == 3 && args[0] == "access" && args[1] == "login":
		fmt.Fprintln(os.Stderr, "A browser window should have opened at the following URL:")
		fmt.Fprintln(os.Stderr, "https://team.cloudflareaccess.com/cdn-cgi/access/cli?redirect_url=x")
		if err := os.WriteFile(tokenFile, []byte(jwt), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		fmt.Printf("Successfully fetched your token:\n\n%s\n\n", jwt)
		return 0
	}
	fmt.Fprintln(os.Stderr, "unknown command")
	return 2
}

func TestCloudflaredToken(t *testing.T) {
	jwt := liveJWT(t)
	path, dir := fakeCloudflared(t, jwt)
	cf := Cloudflared{Path: path}
	_, err := cf.Token(context.Background(), "https://notes.example.com")
	if !errors.Is(err, ErrNoCloudflaredToken) || !strings.Contains(err.Error(), "Unable to find token") {
		t.Fatalf("got %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(jwt+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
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
	if err := os.Remove(filepath.Join(dir, "calls")); err != nil {
		t.Fatal(err)
	}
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
