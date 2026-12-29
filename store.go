// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess

import (
	"sort"
	"strings"
	"sync"
)

// TokenStore keeps the application Token for each host. Hosts are passed in
// lower case. Implementations must be safe for concurrent use, since every
// request through the transport reads the store.
//
// If you persist tokens, keep them somewhere private: a token is as good as a
// sign-in until it expires.
type TokenStore interface {
	Get(host string) *Token
	Put(host string, t *Token)
	Remove(host string)
}

// MemoryStore is a TokenStore that keeps tokens in memory only.
// The zero value is ready to use.
type MemoryStore struct {
	mu sync.Mutex
	m  map[string]*Token
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

// Get returns host's token, or nil.
func (s *MemoryStore) Get(host string) *Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[strings.ToLower(host)]
}

// Put stores t for host. A nil t removes the entry.
func (s *MemoryStore) Put(host string, t *Token) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t == nil {
		delete(s.m, strings.ToLower(host))
		return
	}
	if s.m == nil {
		s.m = map[string]*Token{}
	}
	s.m[strings.ToLower(host)] = t
}

// Remove forgets host's token.
func (s *MemoryStore) Remove(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, strings.ToLower(host))
}

// Clear forgets every token.
func (s *MemoryStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = nil
}

// removeIf removes host's token only if it is still old, so a sign-in that
// finished in the meantime is not undone.
func (s *MemoryStore) removeIf(host string, old *Token) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := strings.ToLower(host)
	if cur, ok := s.m[h]; ok && cur.jwt == old.jwt {
		delete(s.m, h)
	}
}

// String lists the hosts that have a token, never the tokens.
func (s *MemoryStore) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	hosts := make([]string, 0, len(s.m))
	for h := range s.m {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return "MemoryStore{" + strings.Join(hosts, ",") + "}"
}
