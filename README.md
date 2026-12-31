# go-cf-access

Go HTTP client support for apps behind [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/).

Point a normal Go client at an app behind Access and you get a 302 to a login page, then an HTML page where you expected JSON. This package wraps an `http.Client` so that:

- service tokens go only to the hosts you list, over HTTPS
- a sign-in token (cookie or `cf-access-token` header) is reused and dropped when it expires
- an Access challenge comes back as an error you can check, instead of a login page
- a sign-in can run once (for example through `cloudflared`) and the request is retried

No dependencies outside the standard library. It is the Go counterpart of [okhttp-cf-access](https://github.com/happyx94/okhttp-cf-access). Not affiliated with Cloudflare.

## Install

```
go get github.com/happyx94/go-cf-access
```

Needs Go 1.22 or newer.

## Service token

```go
import cfaccess "github.com/happyx94/go-cf-access"

tok, ok := cfaccess.ServiceTokenFromEnv() // CF_ACCESS_CLIENT_ID, CF_ACCESS_CLIENT_SECRET
if !ok {
	log.Fatal("no service token")
}
acc, err := cfaccess.New(cfaccess.Config{
	Hosts:        []string{"notes.example.com", "*.lab.example.com"},
	ServiceToken: &tok,
})
if err != nil {
	log.Fatal(err)
}
client := acc.Client(nil) // or acc.Client(yourClient), or acc.Transport(yourTransport)

resp, err := client.Get("https://notes.example.com/api/notes")
if errors.Is(err, cfaccess.ErrDenied) {
	// Access refused the token. Check that the app has a Service Auth policy for it.
}
```

Different hosts can get different tokens with `ServiceTokens`, or you can look them up per request with `ServiceTokenFunc`.

### One header instead of two

An Access application can be set to read the service token from a single header (`read_service_tokens_from_header`, set through the API or the `cf` CLI, for example to `Authorization`). Set `HeaderName` on the token to the same name:

```go
tok := cfaccess.ServiceToken{ClientID: id, ClientSecret: secret, HeaderName: "Authorization"}
```

Requests then carry `Authorization: {"cf-access-client-id":"...","cf-access-client-secret":"..."}` instead of the two `CF-Access-Client-*` headers. If a request already has that header, it is left alone and no service token is sent. `tok.HeaderValue()` returns the value on its own, for a tool that asks for one header name and value. `RedactHeader` masks that value under any header name. Names Cloudflare or the HTTP stack own (`Proxy-*`, `Sec-*`, `Cf-*`, `Cookie`, `Host` and a few others) are refused.

If you set that value on a request yourself, `http.Client` copies it to redirect targets on the same domain and its subdomains. Let the transport add it instead: it adds it on each hop to a listed host only.

## Other clients

Anything that takes an `*http.Client` or an `http.RoundTripper` works. Wrap the transport you already use so its timeouts, proxy and TLS settings stay as they are. For example the Prometheus query client from `github.com/prometheus/client_golang/api`:

```go
import (
	"github.com/prometheus/client_golang/api"
	v1 "github.com/prometheus/client_golang/api/prometheus/v1"
)

promClient, err := api.NewClient(api.Config{
	Address:      "https://prometheus.example.com",
	RoundTripper: acc.Transport(api.DefaultRoundTripper),
})
if err != nil {
	log.Fatal(err)
}
// Recent client_golang releases return four values here.
result, _, _, err := v1.NewAPI(promClient).Query(ctx, "up", time.Now())
```

For a WebSocket dialer, a media player or anything else that only takes plain headers:

```go
h, err := acc.Header(u, true)
```

Once you hand these headers out, keeping them away from other hosts is up to that client. There is a remote_write style example in `example_test.go`.

## User sign-in with cloudflared

If `cloudflared` is installed, it can handle the browser sign-in and keep the token between runs:

```go
acc, err := cfaccess.New(cfaccess.Config{
	Hosts: []string{"grafana.example.com"},
	Login: cfaccess.Cloudflared{Output: os.Stderr}.LoginFunc(),
})
```

The first request that hits a login redirect (or an Access 401) runs `cloudflared access login`, then `cloudflared access token`, and retries once. cloudflared checks its saved token with Access first: if Access still accepts it, no browser opens; if Access refused it (revoked, or the session was cut short), cloudflared starts a browser sign-in. If cloudflared's token has five seconds or less left, the sign-in waits for it to expire and runs `cloudflared access login` again for a new one. Concurrent requests to the same host share one sign-in. The sign-in runs under the request's context, so give the client a Timeout long enough for a person to finish in the browser. Requests with a body are retried only when the body can be replayed (`GetBody` is set, which `http.NewRequest` does for `bytes.Buffer`, `bytes.Reader` and `strings.Reader` bodies).

Any other `LoginFunc` works too: return the token and it gets stored.

Don't send a service token and run a sign-in for the same host. A service token that Access turns down is reported as `service token rejected`, and no sign-in runs.

## Storing tokens

Sign-in tokens live in a `MemoryStore` by default, so they are gone when the process exits. To keep them between runs, set `Store` to anything with `Get`, `Put` and `Remove` for a host. It must be safe for concurrent use and cheap to call, since every request reads it. Hosts arrive in lower case. `ExampleTokenStore` in `example_store_test.go` keeps them in a JSON file only you can read. A stored token is as good as a sign-in until it expires, so keep it private.

`cloudflared` already saves its own tokens, so with `Cloudflared{}.LoginFunc()` the default store is usually enough.

A `CF_Authorization` cookie that Access sets in a response is saved to the store too, unless you set `IgnoreSetCookie`. An empty or expired one removes the stored token. `Placement: cfaccess.PlaceCookie` sends the stored token as that cookie instead of the `cf-access-token` header. Keep the header (the default) if the client also has a cookie jar, since a `CF_Authorization` cookie from the jar takes the place of the stored one.

`acc.SignOut(host)` removes the host's token from the store. It doesn't touch a cookie jar or the tokens `cloudflared` saved, so with `Cloudflared{}.LoginFunc()` the next request can sign in again without a browser, as long as Access still accepts cloudflared's token.

## Errors

A challenge comes back as `*cfaccess.Error`, wrapped in `*url.Error` by `http.Client`:

```go
var ae *cfaccess.Error
if errors.As(err, &ae) {
	fmt.Println(ae.Challenge.Reason) // login required, token expired, service token rejected, denied
	fmt.Println(ae.Challenge)        // query values masked; ae.Challenge.URL opens the sign-in in a browser
}
```

`errors.Is(err, cfaccess.ErrLoginRequired)` matches the cases a sign-in can fix, and `ErrDenied` matches the rest.

A 401 or 403 is treated as an Access challenge only when it came from Cloudflare's edge and looks like Access wrote it. Your own server's 403 passes through with its body intact. You can swap in your own `Detector`.

## Safety notes

- Don't list a wildcard on a domain other people can host on, like `*.pages.dev` or `*.github.io`. Every site there would get your credentials.
- If you set `req.Host` to a different name than the URL's host, that request gets no credentials.
- Credentials are added inside the transport on each hop. When `http.Client` follows a redirect to a different host, nothing this package added goes along.
- Plain `http://` gets nothing unless you set `AllowInsecureHTTP`.
- `ServiceToken`, `Token`, `MemoryStore`, `Access` and `Challenge` all print with secrets masked. `RedactHeader` and `RedactURL` are there for your own logging.
- Token claims are read without checking the signature. They are only used to know when to stop sending a token. Servers should verify the `Cf-Access-Jwt-Assertion` header properly instead.

## Other languages

- TypeScript and JavaScript (`fetch` on Node, Bun, Deno and Workers): [cf-access-fetch](https://github.com/happyx94/cf-access-fetch) on npm
- Kotlin, JVM and Android (OkHttp): [okhttp-cf-access](https://github.com/happyx94/okhttp-cf-access)

## License

Apache-2.0
