// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

package cfaccess_test

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"

	cfaccess "github.com/happyx94/go-cf-access"
)

func Example() {
	tok, ok := cfaccess.ServiceTokenFromEnv() // CF_ACCESS_CLIENT_ID, CF_ACCESS_CLIENT_SECRET
	if !ok {
		log.Fatal("set CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET")
	}
	acc, err := cfaccess.New(cfaccess.Config{
		Hosts:        []string{"notes.example.com"},
		ServiceToken: &tok,
	})
	if err != nil {
		log.Fatal(err)
	}
	client := acc.Client(http.DefaultClient)

	resp, err := client.Get("https://notes.example.com/api/notes")
	switch {
	case errors.Is(err, cfaccess.ErrDenied):
		log.Fatal("Access refused the service token: check the Service Auth policy")
	case err != nil:
		log.Fatal(err)
	}
	defer resp.Body.Close()
	fmt.Println(resp.Status)
}

func Example_cloudflared() {
	acc, err := cfaccess.New(cfaccess.Config{
		Hosts: []string{"*.example.com"},
		// Reuse cloudflared's saved sign-in, or open a browser once.
		Login: cfaccess.Cloudflared{}.LoginFunc(),
	})
	if err != nil {
		log.Fatal(err)
	}
	resp, err := acc.Client(nil).Get("https://grafana.example.com/api/health")
	if err != nil {
		var ae *cfaccess.Error
		if errors.As(err, &ae) {
			log.Fatalf("still blocked: %s", ae.Challenge)
		}
		log.Fatal(err)
	}
	defer resp.Body.Close()
}

func ExampleAccess_Header() {
	tok, _ := cfaccess.ServiceTokenFromEnv()
	acc, err := cfaccess.New(cfaccess.Config{Hosts: []string{"live.example.com"}, ServiceToken: &tok})
	if err != nil {
		log.Fatal(err)
	}
	// For a WebSocket dialer or any client that only takes plain headers.
	u, _ := url.Parse("wss://live.example.com/socket")
	h, err := acc.Header(u, true)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(cfaccess.RedactHeader(h))
}
