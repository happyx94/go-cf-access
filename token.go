// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// CookieName is the cookie Cloudflare Access keeps the application token in.
const CookieName = "CF_Authorization"

// DefaultExpirySkew is how long before its exp claim a Token counts as expired,
// so a request does not race the expiry.
const DefaultExpirySkew = 30 * time.Second

// Token is a Cloudflare Access application token: the JWT that Access puts in
// the CF_Authorization cookie after a sign-in, or that `cloudflared access
// token` prints.
//
// The claims are read without checking the signature. That is on purpose: a
// client only needs exp to know when to sign in again, and Cloudflare checks
// the token on every request. Never use these claims to make an authorization
// decision on a server.
//
// String and GoString never print the JWT.
type Token struct {
	jwt   string
	exp   time.Time
	iat   time.Time
	email string
}

// ParseToken wraps a JWT. It fails only when the value can't be sent as a
// cookie or header. A value that isn't a readable JWT is still accepted; it
// just has no expiry.
func ParseToken(jwt string) (*Token, error) {
	jwt = strings.TrimSpace(jwt)
	if jwt == "" {
		return nil, errors.New("cfaccess: empty token")
	}
	if !headerSafe(jwt) || strings.ContainsAny(jwt, ";,\"\\") {
		return nil, errors.New("cfaccess: token has characters that are not allowed in a cookie value")
	}
	t := &Token{jwt: jwt}
	t.readClaims()
	return t, nil
}

func (t *Token) readClaims() {
	parts := strings.Split(t.jwt, ".")
	if len(parts) != 3 {
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var claims map[string]any
	if dec.Decode(&claims) != nil {
		return
	}
	t.exp = numericTime(claims["exp"])
	t.iat = numericTime(claims["iat"])
	if e, ok := claims["email"].(string); ok {
		t.email = e
	}
}

func numericTime(v any) time.Time {
	n, ok := v.(json.Number)
	if !ok {
		return time.Time{}
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > 1e11 {
		return time.Time{}
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC()
}

// JWT returns the raw token. Treat it like a password.
func (t *Token) JWT() string { return t.jwt }

// ExpiresAt is the exp claim, or the zero time when there is none.
func (t *Token) ExpiresAt() time.Time { return t.exp }

// IssuedAt is the iat claim, or the zero time.
func (t *Token) IssuedAt() time.Time { return t.iat }

// Email is the email claim. Tokens from a service token sign-in have none.
func (t *Token) Email() string { return t.email }

// Expired reports whether the token's exp has passed at now, counting skew
// early. A token without exp never expires here.
func (t *Token) Expired(now time.Time, skew time.Duration) bool {
	if t.exp.IsZero() {
		return false
	}
	return !now.Add(skew).Before(t.exp)
}

// String describes the token without the JWT.
// It has a value receiver so a Token printed by value is masked too.
func (t Token) String() string {
	exp := "none"
	if !t.exp.IsZero() {
		exp = t.exp.Format(time.RFC3339)
	}
	if t.email != "" {
		return fmt.Sprintf("Token{Email: %s, Expires: %s, JWT: %s}", t.email, exp, Mask)
	}
	return fmt.Sprintf("Token{Expires: %s, JWT: %s}", exp, Mask)
}

// GoString is the same as String.
func (t Token) GoString() string { return t.String() }

// TokenFromCookieHeader reads the CF_Authorization value out of a Cookie
// header ("a=b; CF_Authorization=...; c=d"). It returns nil when the cookie is
// missing or doesn't look like a JWT.
func TokenFromCookieHeader(header string) *Token {
	for _, part := range strings.Split(header, ";") {
		name, value, ok := strings.Cut(part, "=")
		if !ok || strings.TrimSpace(name) != CookieName {
			continue
		}
		return jwtLike(strings.Trim(strings.TrimSpace(value), "\""))
	}
	return nil
}

func jwtLike(v string) *Token {
	if strings.Count(v, ".") != 2 {
		return nil
	}
	t, err := ParseToken(v)
	if err != nil {
		return nil
	}
	return t
}
