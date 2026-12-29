// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

// Package cfaccess makes Go HTTP clients work with servers behind Cloudflare
// Access.
//
// Without it, a request to a protected host gets redirected to an Access
// login page and the caller ends up parsing HTML as JSON. With it, an
// http.Client sends a service token or a saved sign-in token to the hosts you
// list, and an Access challenge comes back as an *Error you can act on:
//
//	acc, err := cfaccess.New(cfaccess.Config{
//		ServiceTokens: []cfaccess.HostServiceToken{
//			{Host: "notes.example.com", Token: cfaccess.ServiceToken{ClientID: id, ClientSecret: secret}},
//		},
//	})
//	client := acc.Client(nil)
//	resp, err := client.Get("https://notes.example.com/api/notes")
//	if errors.Is(err, cfaccess.ErrLoginRequired) { ... }
//
// Credentials are added inside the transport, one hop at a time, so they
// only go to protected hosts over HTTPS. When http.Client follows a redirect
// to another host, nothing this package added goes along.
//
// For user sign-in, Cloudflared.LoginFunc reuses or creates a token with the
// cloudflared command. Any other LoginFunc works too: return a token and the
// request is retried once.
//
// This package is not affiliated with Cloudflare.
package cfaccess
