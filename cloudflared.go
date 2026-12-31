// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Cloudflared gets application tokens from the cloudflared command, which
// keeps its own sign-in per application. It runs
//
//	cloudflared access login <url>
//	cloudflared access token -app=<url>
//
// so the user signs in once in a browser and later runs reuse the token
// cloudflared saved, as long as Access still accepts it.
type Cloudflared struct {
	// Path to the cloudflared binary. Defaults to "cloudflared" on PATH.
	Path string
	// Output receives what `cloudflared access login` prints, including the
	// sign-in URL to open if no browser could be started. Defaults to
	// discarding it. The token itself is never written here.
	Output io.Writer
}

// ErrNoCloudflaredToken is returned by Cloudflared.Token when cloudflared has
// no saved token for the application.
var ErrNoCloudflaredToken = errors.New("cfaccess: cloudflared has no token for this application")

func (c Cloudflared) path() string {
	if c.Path != "" {
		return c.Path
	}
	return "cloudflared"
}

// Token returns the token cloudflared saved for appURL, or an error wrapping
// ErrNoCloudflaredToken when there isn't one.
func (c Cloudflared) Token(ctx context.Context, appURL string) (*Token, error) {
	if err := checkAppURL(appURL); err != nil {
		return nil, err
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, c.path(), "access", "token", "-app="+appURL)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("%w (%s)", ErrNoCloudflaredToken, lastLine(stderr.String()))
		}
		return nil, fmt.Errorf("cfaccess: running cloudflared: %w", err)
	}
	t := jwtLike(strings.TrimSpace(stdout.String()))
	if t == nil {
		return nil, fmt.Errorf("%w (cloudflared printed no token)", ErrNoCloudflaredToken)
	}
	return t, nil
}

// Login runs `cloudflared access login`. If Access no longer accepts the
// token cloudflared saved (or there is none), it opens a browser and waits
// for the sign-in to finish.
func (c Cloudflared) Login(ctx context.Context, appURL string) error {
	if err := checkAppURL(appURL); err != nil {
		return err
	}
	out := c.Output
	if out == nil {
		out = io.Discard
	}
	var stderr bytes.Buffer
	sw := &syncWriter{w: out}
	cmd := exec.CommandContext(ctx, c.path(), "access", "login", appURL)
	// cloudflared prints the token after a sign-in. Keep it off Output.
	stdoutF := &tokenFilter{w: sw}
	stderrF := &tokenFilter{w: io.MultiWriter(sw, &stderr)}
	cmd.Stdout = stdoutF
	cmd.Stderr = stderrF
	err := cmd.Run()
	stdoutF.flush()
	stderrF.flush()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("cfaccess: cloudflared access login failed: %w (%s)", err, lastLine(stderr.String()))
	}
	return nil
}

// LoginFunc returns a LoginFunc for Config.Login. It runs
// `cloudflared access login`, then reads the token cloudflared saved.
//
// cloudflared's login checks a saved token with Access first: if Access
// still accepts it, login returns without opening a browser; if Access
// refuses it (revoked, or the session was cut short), cloudflared drops it
// and starts a browser sign-in. So a token Access refuses for the
// application is not handed back again, even in a new process, at the cost of
// one check with Access per sign-in.
//
// cloudflared keeps handing out its saved token until the second after its
// exp, and only then gets a new one (from its saved Access session, or with
// a browser sign-in). If the token it returns expires within five seconds,
// LoginFunc waits until cloudflared counts it as expired and runs the login
// again, so the retry doesn't carry a token that runs out on the way. The
// wait is bounded by the request's context.
//
// These checks use the real clock, not Config.Now, because they have to
// agree with cloudflared's.
func (c Cloudflared) LoginFunc() LoginFunc {
	return func(ctx context.Context, ch *Challenge) (*Token, error) {
		if ch.URL == nil {
			return nil, errors.New("cfaccess: challenge has no URL")
		}
		scheme := "https"
		if s := strings.ToLower(ch.URL.Scheme); s == "http" || s == "ws" {
			scheme = "http"
		}
		app := (&url.URL{Scheme: scheme, Host: ch.URL.Host}).String()
		if err := c.Login(ctx, app); err != nil {
			return nil, err
		}
		t, err := c.Token(ctx, app)
		if err != nil {
			return nil, err
		}
		exp := t.ExpiresAt()
		if exp.IsZero() || time.Until(exp) > cloudflaredRenewWithin {
			return t, nil
		}
		// cloudflared drops a saved token once the current Unix second is
		// past exp.
		timer := time.NewTimer(time.Until(exp.Truncate(time.Second).Add(time.Second)))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		// Returned as is: a second short-lived token is not waited out again.
		if err := c.Login(ctx, app); err != nil {
			return nil, err
		}
		return c.Token(ctx, app)
	}
}

// cloudflaredRenewWithin is how close to its exp a token from cloudflared
// can be before LoginFunc waits for it to expire and gets a new one instead.
const cloudflaredRenewWithin = 5 * time.Second

func checkAppURL(appURL string) error {
	u, err := url.Parse(appURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.HasPrefix(appURL, "-") {
		return fmt.Errorf("cfaccess: %q is not an application URL like https://app.example.com", appURL)
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	if s == "" {
		return "no output"
	}
	return redactJWTs(s)
}

// redactJWTs masks anything that looks like a JWT in text cloudflared printed.
func redactJWTs(s string) string {
	return jwtRe.ReplaceAllString(s, Mask)
}

var jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// tokenFilter passes lines through, masking JWTs.
type tokenFilter struct {
	w   io.Writer
	buf []byte
}

func (f *tokenFilter) Write(p []byte) (int, error) {
	f.buf = append(f.buf, p...)
	for {
		i := bytes.IndexByte(f.buf, '\n')
		if i < 0 {
			break
		}
		line := redactJWTs(string(f.buf[:i]))
		f.buf = f.buf[i+1:]
		if _, err := io.WriteString(f.w, line+"\n"); err != nil {
			return len(p), nil
		}
	}
	return len(p), nil
}

// flush writes a last line that had no newline.
func (f *tokenFilter) flush() {
	if len(f.buf) > 0 {
		io.WriteString(f.w, redactJWTs(string(f.buf)))
		f.buf = nil
	}
}

// syncWriter lets stdout and stderr share one Output.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
