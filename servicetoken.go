// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// ServiceToken is a Cloudflare Access service token, sent as the
// CF-Access-Client-Id and CF-Access-Client-Secret request headers.
//
// Its String and GoString methods never print the secret, so a token that ends
// up in a log line or a %v / %#v format stays masked.
type ServiceToken struct {
	ClientID     string
	ClientSecret string

	// HeaderName, when set, sends the token in this one header instead of the two
	// CF-Access-Client-* headers, as
	// {"cf-access-client-id":"...","cf-access-client-secret":"..."}. Use it
	// when the Access application has read_service_tokens_from_header set to
	// the same name, for example "Authorization". If the request already has
	// this header, it is left alone and no service token is sent.
	HeaderName string
}

// String returns the client ID with the secret masked.
func (t ServiceToken) String() string {
	if t.HeaderName != "" {
		return fmt.Sprintf("ServiceToken{ClientID: %s, ClientSecret: %s, HeaderName: %s}", t.ClientID, Mask, t.HeaderName)
	}
	return fmt.Sprintf("ServiceToken{ClientID: %s, ClientSecret: %s}", t.ClientID, Mask)
}

// HeaderValue returns the value Access expects in a
// read_service_tokens_from_header header. It holds the secret, so treat it
// like a password. It doesn't check the token; call Validate first if it comes
// from outside.
//
// If you set this value on a request yourself, http.Client copies it to
// redirect targets on the same domain and its subdomains (it only strips
// Authorization and cookies on other domains). Let Transport add it instead.
func (t ServiceToken) HeaderValue() string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(struct {
		ID     string `json:"cf-access-client-id"`
		Secret string `json:"cf-access-client-secret"`
	}{t.ClientID, t.ClientSecret})
	return strings.TrimSuffix(b.String(), "\n")
}

// Header names a service token can't be sent in: Access reads these for other
// things, or net/http owns them.
var reservedTokenHeaders = map[string]bool{
	"Cf-Access-Client-Id":     true,
	"Cf-Access-Client-Secret": true,
	"Cf-Access-Token":         true,
	"Cf-Access-Jwt-Assertion": true,
	"Cookie":                  true,
	"Set-Cookie":              true,
	"Host":                    true,
	"Connection":              true,
	"Content-Length":          true,
	"Transfer-Encoding":       true,
	"Proxy-Authorization":     true,
	"Proxy-Connection":        true,
	"Keep-Alive":              true,
	"Te":                      true,
	"Trailer":                 true,
	"Upgrade":                 true,
	"Expect":                  true,
	"Origin":                  true,
	"Referer":                 true,
}

// Prefixes that browsers' fetch refuses or that Cloudflare sets itself. Kept
// the same as the TypeScript package.
var reservedTokenHeaderPrefixes = []string{"proxy-", "sec-", "cf-"}

// GoString is the same as String, so %#v never prints the secret.
func (t ServiceToken) GoString() string { return t.String() }

// Validate reports whether both values are set and safe to put in an HTTP header.
func (t ServiceToken) Validate() error {
	if t.ClientID == "" || t.ClientSecret == "" {
		return errors.New("cfaccess: service token needs both a client ID and a client secret")
	}
	if !headerSafe(t.ClientID) {
		return errors.New("cfaccess: service token client ID has characters that are not allowed in an HTTP header")
	}
	if !headerSafe(t.ClientSecret) {
		return errors.New("cfaccess: service token client secret has characters that are not allowed in an HTTP header")
	}
	if t.HeaderName != "" {
		if !validHeaderName(t.HeaderName) {
			return errors.New("cfaccess: service token HeaderName is not a valid header name")
		}
		lower := strings.ToLower(t.HeaderName)
		reserved := reservedTokenHeaders[http.CanonicalHeaderKey(t.HeaderName)]
		for _, p := range reservedTokenHeaderPrefixes {
			reserved = reserved || strings.HasPrefix(lower, p)
		}
		if reserved {
			return fmt.Errorf("cfaccess: service token can't be sent in the %s header", t.HeaderName)
		}
	}
	return nil
}

// validHeaderName reports whether v is an HTTP token (RFC 9110).
func validHeaderName(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0 {
			continue
		}
		return false
	}
	return true
}

// Environment variables read by ServiceTokenFromEnv.
const (
	EnvClientID     = "CF_ACCESS_CLIENT_ID"
	EnvClientSecret = "CF_ACCESS_CLIENT_SECRET"
)

// ServiceTokenFromEnv reads CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET.
// ok is false when either is unset or empty. Surrounding whitespace is trimmed,
// since values pasted into env files often carry a trailing newline.
func ServiceTokenFromEnv() (tok ServiceToken, ok bool) {
	id := strings.TrimSpace(os.Getenv(EnvClientID))
	secret := strings.TrimSpace(os.Getenv(EnvClientSecret))
	if id == "" || secret == "" {
		return ServiceToken{}, false
	}
	return ServiceToken{ClientID: id, ClientSecret: secret}, true
}

// headerSafe is printable ASCII without spaces: what Cloudflare issues.
func headerSafe(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}
