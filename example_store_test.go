// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess_test

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"

	cfaccess "github.com/happyx94/go-cf-access"
)

// fileStore is a TokenStore that keeps sign-in tokens in a JSON file only
// you can read, so a command line tool doesn't sign in again on every run.
// The file is read once and written on every change.
type fileStore struct {
	mu   sync.Mutex
	path string
	m    map[string]string // host -> JWT
}

func (s *fileStore) loadLocked() {
	if s.m != nil {
		return
	}
	if b, err := os.ReadFile(s.path); err == nil {
		_ = json.Unmarshal(b, &s.m)
	}
	if s.m == nil {
		s.m = map[string]string{}
	}
}

func (s *fileStore) saveLocked() {
	b, err := json.Marshal(s.m)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return
	}
	// Write to a temp file, sync it and rename, so a reader never sees half
	// a file. Errors are dropped: the worst case is signing in again.
	f, err := os.CreateTemp(filepath.Dir(s.path), ".tokens-*")
	if err != nil {
		return
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil || os.Rename(f.Name(), s.path) != nil {
		_ = os.Remove(f.Name())
	}
}

func (s *fileStore) Get(host string) *cfaccess.Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	jwt, ok := s.m[host]
	if !ok {
		return nil
	}
	t, err := cfaccess.ParseToken(jwt)
	if err != nil {
		return nil
	}
	return t
}

func (s *fileStore) Put(host string, t *cfaccess.Token) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	if t == nil {
		delete(s.m, host)
	} else {
		s.m[host] = t.JWT()
	}
	s.saveLocked()
}

func (s *fileStore) Remove(host string) { s.Put(host, nil) }

// A TokenStore backed by a file, for tools that sign in through their own
// LoginFunc or pick up the CF_Authorization cookie an app sets. Expired
// tokens are dropped by the transport, so the store doesn't check exp.
func ExampleTokenStore() {
	dir, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	acc, err := cfaccess.New(cfaccess.Config{
		Hosts: []string{"grafana.example.com"},
		Store: &fileStore{path: filepath.Join(dir, "mytool", "cf-access-tokens.json")},
	})
	if err != nil {
		log.Fatal(err)
	}
	resp, err := acc.Client(nil).Get("https://grafana.example.com/api/health")
	if err != nil {
		log.Fatal(err)
	}
	resp.Body.Close()
	// Later, to sign out of one host:
	acc.SignOut("grafana.example.com")
}
