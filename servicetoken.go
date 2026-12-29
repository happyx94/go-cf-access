// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"errors"
	"fmt"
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
}

// String returns the client ID with the secret masked.
func (t ServiceToken) String() string {
	return fmt.Sprintf("ServiceToken{ClientID: %s, ClientSecret: %s}", t.ClientID, Mask)
}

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
	return nil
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
