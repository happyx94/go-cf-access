// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"fmt"
	"sort"
	"strings"
)

// hostMatcher decides which hosts get credentials.
//
//   - "app.example.com" matches exactly that host.
//   - "*.example.com" matches any subdomain ("a.example.com", "a.b.example.com")
//     but not "example.com" itself.
//
// Matching ignores case and the port.
type hostMatcher struct {
	exact    map[string]struct{}
	suffixes []string // ".example.com"
}

func newHostMatcher(patterns []string) (*hostMatcher, error) {
	m := &hostMatcher{exact: map[string]struct{}{}}
	for _, raw := range patterns {
		p, err := normalizePattern(raw)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(p, "*.") {
			m.suffixes = append(m.suffixes, p[1:])
		} else {
			m.exact[p] = struct{}{}
		}
	}
	return m, nil
}

func (m *hostMatcher) empty() bool { return len(m.exact) == 0 && len(m.suffixes) == 0 }

func (m *hostMatcher) match(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	if _, ok := m.exact[h]; ok {
		return true
	}
	for _, s := range m.suffixes {
		if len(h) > len(s) && strings.HasSuffix(h, s) {
			return true
		}
	}
	return false
}

func (m *hostMatcher) String() string {
	out := make([]string, 0, len(m.exact)+len(m.suffixes))
	for h := range m.exact {
		out = append(out, h)
	}
	sort.Strings(out)
	for _, s := range m.suffixes {
		out = append(out, "*"+s)
	}
	return strings.Join(out, ",")
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func normalizePattern(raw string) (string, error) {
	p := normalizeHost(strings.TrimSpace(raw))
	if p == "" {
		return "", fmt.Errorf("cfaccess: empty host pattern")
	}
	if strings.ContainsAny(p, "/:@?#[] ") {
		return "", fmt.Errorf("cfaccess: host pattern %q must be a bare host name like app.example.com or *.example.com (no scheme, port or path)", raw)
	}
	body := strings.TrimPrefix(p, "*.")
	wildcard := body != p
	if body == "" || strings.Contains(body, "*") {
		return "", fmt.Errorf("cfaccess: host pattern %q: only one leading \"*.\" wildcard is supported", raw)
	}
	if wildcard && !strings.Contains(body, ".") {
		return "", fmt.Errorf("cfaccess: host pattern %q: a wildcard needs a domain with at least one dot", raw)
	}
	if strings.HasPrefix(body, ".") || strings.Contains(body, "..") {
		return "", fmt.Errorf("cfaccess: invalid host pattern %q", raw)
	}
	for _, r := range body {
		ok := r == '-' || r == '.' || r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if !ok {
			return "", fmt.Errorf("cfaccess: invalid host pattern %q (use the punycode xn-- form for non-ASCII names)", raw)
		}
	}
	return p, nil
}
