// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"net/http"
	"net/url"
	"strings"
)

// Mask replaces secret values in everything this package prints.
const Mask = "REDACTED"

// SensitiveHeaders are request and response headers whose values should never
// be logged: the service token secret, the application token in header and
// cookie form, the JWT Access forwards to the origin, cookies in general, and
// Authorization (used by Access's single-header service token mode).
var SensitiveHeaders = []string{
	HeaderClientSecret,
	HeaderToken,
	"Cf-Access-Jwt-Assertion",
	"Cookie",
	"Set-Cookie",
	"Authorization",
	"Proxy-Authorization",
}

// IsSensitiveHeader reports whether name is in SensitiveHeaders, ignoring case.
func IsSensitiveHeader(name string) bool {
	for _, s := range SensitiveHeaders {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// RedactHeader returns a copy of h with sensitive values replaced by Mask,
// for logging. A value that carries a service token in single-header form is
// masked under any header name.
func RedactHeader(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vs := range h {
		if IsSensitiveHeader(k) || carriesServiceToken(vs) {
			masked := make([]string, len(vs))
			for i := range masked {
				masked[i] = Mask
			}
			out[k] = masked
			continue
		}
		out[k] = append([]string(nil), vs...)
	}
	return out
}

// RedactURL returns u as a string with any password and every query value
// replaced by Mask (a query part with no "=" is replaced whole), and the
// fragment dropped. Access login URLs carry signed
// metadata and redirect targets in the query, and apps sometimes put tokens
// there too.
func RedactURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.Fragment, cp.RawFragment = "", ""
	if cp.User != nil {
		if _, has := cp.User.Password(); has {
			cp.User = url.UserPassword(cp.User.Username(), Mask)
		}
	}
	if cp.RawQuery != "" {
		parts := strings.Split(cp.RawQuery, "&")
		for i, p := range parts {
			if name, _, ok := strings.Cut(p, "="); ok {
				parts[i] = name + "=" + Mask
			} else if p != "" {
				parts[i] = Mask
			}
		}
		cp.RawQuery = strings.Join(parts, "&")
	}
	return cp.String()
}

func carriesServiceToken(vs []string) bool {
	for _, v := range vs {
		if strings.Contains(strings.ToLower(v), "cf-access-client-secret") {
			return true
		}
	}
	return false
}
