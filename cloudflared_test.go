// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// liveJWT expires an hour from the real clock.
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
	// fakeValidEnv is the one saved token the fake's "Access" still accepts.
	fakeValidEnv = "CFACCESS_FAKE_CLOUDFLARED_VALID"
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
	// Like cloudflared, a saved token is dropped once the current Unix second
	// is past its exp.
	if b, err := os.ReadFile(tokenFile); err == nil && fakeTokenExpired(strings.TrimSpace(string(b))) {
		os.Remove(tokenFile)
	}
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
		// Like cloudflared: a saved token Access accepts means no browser;
		// otherwise it is dropped and a browser sign-in saves a new one.
		if b, err := os.ReadFile(tokenFile); err == nil && os.Getenv(fakeValidEnv) != "" && strings.TrimSpace(string(b)) == os.Getenv(fakeValidEnv) {
			fmt.Printf("Successfully fetched your token:\n\n%s\n\n", strings.TrimSpace(string(b)))
			return 0
		}
		f, _ := os.OpenFile(filepath.Join(dir, "calls"), os.O_APPEND|os.O_WRONLY, 0o600)
		fmt.Fprintln(f, "browser")
		f.Close()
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

func fakeTokenExpired(jwt string) bool {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(b, &claims) != nil || claims.Exp == 0 {
		return false
	}
	return time.Now().Unix() > claims.Exp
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
	t.Setenv(fakeValidEnv, jwt)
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
	want := "access login https://notes.example.com:8443\nbrowser\naccess token -app=https://notes.example.com:8443\n"
	if string(calls) != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", calls, want)
	}
	// A second sign-in reuses the saved token Access still accepts, without
	// opening a browser.
	store.Clear()
	if err := os.Remove(filepath.Join(dir, "calls")); err != nil {
		t.Fatal(err)
	}
	if err := login(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	if got := store.Get("notes.example.com"); got == nil || got.JWT() != jwt {
		t.Fatal("token not stored")
	}
	calls, _ = os.ReadFile(filepath.Join(dir, "calls"))
	if want := "access login https://notes.example.com:8443\naccess token -app=https://notes.example.com:8443\n"; string(calls) != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", calls, want)
	}
}

func TestCloudflaredLoginFuncRefusedSavedToken(t *testing.T) {
	refused := makeJWT(t, map[string]any{"exp": time.Now().Add(time.Hour).Unix(), "n": 1})
	fresh := makeJWT(t, map[string]any{"exp": time.Now().Add(time.Hour).Unix(), "n": 2})
	// cloudflared has an unexpired saved token that Access no longer accepts.
	path, dir := fakeCloudflared(t, fresh)
	t.Setenv(fakeValidEnv, fresh)
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(refused+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ch := &Challenge{Host: "a.example.com", URL: &url.URL{Scheme: "https", Host: "a.example.com", Path: "/api"}, Reason: LoginRequired}
	// Each LoginFunc stands for a new process, with nothing remembered.
	for i := 0; i < 2; i++ {
		tok, err := Cloudflared{Path: path}.LoginFunc()(context.Background(), ch)
		if err != nil {
			t.Fatal(err)
		}
		if tok.JWT() != fresh {
			t.Fatalf("run %d: got the refused saved token", i+1)
		}
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	want := strings.Join([]string{
		"access login https://a.example.com",
		"browser",
		"access token -app=https://a.example.com",
		"access login https://a.example.com",
		"access token -app=https://a.example.com",
		"",
	}, "\n")
	if string(calls) != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", calls, want)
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

func TestCloudflaredLoginFuncRenewsNearExpiry(t *testing.T) {
	near := makeJWT(t, map[string]any{"exp": time.Now().Unix() + 3, "n": 1})
	fresh := makeJWT(t, map[string]any{"exp": time.Now().Add(time.Hour).Unix(), "n": 2})
	// Access still accepts the saved token, but it runs out in about 2s.
	path, dir := fakeCloudflared(t, fresh)
	t.Setenv(fakeValidEnv, near)
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(near+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ch := &Challenge{Host: "a.example.com", URL: &url.URL{Scheme: "https", Host: "a.example.com"}, Reason: TokenExpired}
	start := time.Now()
	tok, err := Cloudflared{Path: path}.LoginFunc()(context.Background(), ch)
	if err != nil {
		t.Fatal(err)
	}
	if tok.JWT() != fresh {
		t.Fatal("got the token that was about to expire")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	want := strings.Join([]string{
		"access login https://a.example.com",
		"access token -app=https://a.example.com",
		"access login https://a.example.com",
		"browser",
		"access token -app=https://a.example.com",
		"",
	}, "\n")
	if string(calls) != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", calls, want)
	}
}

func TestCloudflaredLoginFuncNearExpiryWaitHonorsContext(t *testing.T) {
	near := makeJWT(t, map[string]any{"exp": time.Now().Unix() + 4})
	path, dir := fakeCloudflared(t, near)
	t.Setenv(fakeValidEnv, near)
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(near+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	ch := &Challenge{Host: "a.example.com", URL: &url.URL{Scheme: "https", Host: "a.example.com"}, Reason: TokenExpired}
	if _, err := (Cloudflared{Path: path}).LoginFunc()(ctx, ch); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	// The deadline ended the wait, not the first login or token run.
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if want := "access login https://a.example.com\naccess token -app=https://a.example.com\n"; string(calls) != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", calls, want)
	}
}
