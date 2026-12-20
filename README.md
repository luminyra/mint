<img align="right" src="https://images.luminyra.dev/luminyra/github/mint/logo-v5.webp" alt="Two hands shaking beneath a certificate." width="96" height="96">

# mint

mint manages the TLS certificates of Go servers and clients: it loads them, picks the right one for each handshake, and picks up renewed files without a restart. It builds `*tls.Config` values for TLS and mutual TLS whose certificates and certificate authorities can change while connections keep arriving.

- **Several certificates, chosen by name.** Exact names, `*.` wildcards and a default. With both an ECDSA and an RSA certificate for a name, each client gets one it can verify.
- **Hot reload.** Renewed files, including Kubernetes secret updates, take effect on the next handshake. A half written or mismatched pair is reported and the last good set stays in use.
- **Mutual TLS both ways.** Servers verify client certificates and clients verify servers against authorities that reload too.
- **Expiry in view.** List what is loaded with its `NotAfter`, and get a warning before a certificate expires.
- **Certificates for tests.** An in-memory certificate authority, so local runs and tests need no `openssl`.
- **Plain Go.** Standard library only, ordinary `crypto/tls` types, and picking a certificate takes no lock and, for one certificate per name, allocates nothing.

<p align="center"><img src="https://images.luminyra.dev/luminyra/github/mint/cover-v4.webp" alt="A sprig of mint and a leaf print on a card tied with green ribbon." width="640"></p>

## Contents

- [When to use it](#when-to-use-it) · [Install](#install) · [Getting started](#getting-started)
- [Common tasks](#common-tasks) · [How it works](#how-it-works) · [Performance](#performance) · [API at a glance](#api-at-a-glance)

## When to use it

Use mint when your program terminates TLS itself, or calls services with a private authority or a client certificate, and the certificates are renewed while it runs: by cert-manager, Vault agent, a Kubernetes secret or a cron job.

| Instead of mint | When | What mint adds |
| --- | --- | --- |
| `tls.LoadX509KeyPair` | one certificate that changes only at deploy time | reload, selection among several, expiry warnings |
| [`autocert`](https://pkg.go.dev/golang.org/x/crypto/acme/autocert) | public names with certificates from Let's Encrypt | mint has no ACME; it serves certificates something else obtains |
| [controller-runtime `certwatcher`](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/certwatcher) | one reloading pair inside a Kubernetes operator | several pairs by name, reloading authorities, mutual TLS configurations |
| A service mesh | you want TLS handled outside your processes | mint is for doing it in the process |

mint does not obtain or renew certificates, and it does not check revocation (CRL or OCSP).

## Install

```sh
go get github.com/luminyra/mint
```

mint requires Go 1.27 or later and uses only the standard library.

## Getting started

The program below creates an authority in memory, serves HTTPS with a certificate from it and calls itself. Copy it into `main.go` and run it with `go run .`:

```go
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"

	"github.com/luminyra/mint"
)

func main() {
	ca, err := mint.NewCA("dev CA")
	check(err)
	pair, err := ca.Issue(mint.Leaf{Hosts: []string{"localhost", "127.0.0.1"}})
	check(err)

	store, err := mint.New(mint.Config{
		Source:        func() ([]mint.KeyPair, error) { return []mint.KeyPair{pair}, nil },
		ExpiryWarning: -1, // the certificate lives for a day
	})
	check(err)
	serverTLS, err := mint.ServerTLS(mint.ServerOptions{Certificates: store})
	check(err)

	server := &http.Server{
		TLSConfig: serverTLS,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "hello over %s", r.Proto)
		}),
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	go server.ServeTLS(listener, "", "")
	defer server.Close()

	roots, err := mint.NewBundle(mint.BundleConfig{
		Source: func() ([]byte, error) { return ca.PEM(), nil },
	})
	check(err)
	clientTLS, err := mint.ClientTLS(mint.ClientOptions{RootCAs: roots, ServerName: "localhost"})
	check(err)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS, ForceAttemptHTTP2: true}}

	res, err := client.Get("https://" + listener.Addr().String())
	check(err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	check(err)
	fmt.Println(string(body))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
```

It prints `hello over HTTP/2.0`.

## Common tasks

### Serve certificates from files

The first pair is the default, used when a client asks for no name or an unknown one. Names come from each certificate's subject alternative names, so there is nothing to map by hand:

```go
store, err := mint.New(mint.Config{
	CertFile: "/etc/tls/default/tls.crt",
	KeyFile:  "/etc/tls/default/tls.key",
	Certificates: []mint.Files{
		{CertFile: "/etc/tls/shop/tls.crt", KeyFile: "/etc/tls/shop/tls.key"},
		{CertFile: "/etc/tls/shop-rsa/tls.crt", KeyFile: "/etc/tls/shop-rsa/tls.key"},
	},
})
if err != nil {
	return err
}
cfg, err := mint.ServerTLS(mint.ServerOptions{Certificates: store})
```

A certificate file holds the leaf first, then its intermediates.

### Reload renewed certificates

<p align="center"><a href="https://images.luminyra.dev/luminyra/github/mint/demo-v4.webp"><img src="https://images.luminyra.dev/luminyra/github/mint/demo-v4.webp" alt="A mismatched key keeps certificate A in service. Once certificate B and key B match, the next handshake uses B." width="760"></a></p>

`Run` blocks and watches the files until its context ends. It fits [srv](https://github.com/luminyra/srv) as a worker; each `Store` and `Bundle` runs its own:

```go
app.Add(
	srv.Worker("certificates", store.Run),
	srv.Worker("client-cas", clientCAs.Run),
)
```

Without srv, `go store.Run(ctx)` does the same. `Reload` loads at once and returns the error, for an admin endpoint or a signal handler. Set `OnReload` to count failures; without it they are logged.

### Require client certificates

```go
clientCAs, err := mint.NewBundle(mint.BundleConfig{File: "/etc/tls/clients-ca.pem"})
if err != nil {
	return err
}
cfg, err := mint.ServerTLS(mint.ServerOptions{
	Certificates: store,
	ClientCAs:    clientCAs,
	// OptionalClientCert: true, // also accept clients without one
	Base: &tls.Config{MinVersion: tls.VersionTLS13},
})
```

The verified client is in `r.TLS.VerifiedChains`. Verifying the chain says who the client is, not what it may do: check its name in your handler, or in `Base.VerifyConnection` to refuse it during the handshake.

Put further settings in `Base`. The default ALPN protocols are `h2` and `http/1.1`; set `Base.NextProtos` to `[]string{"http/1.1"}` for a server that does not speak HTTP/2.

### Call a service that uses a private authority

```go
roots, err := mint.NewBundle(mint.BundleConfig{File: "/etc/tls/ca.pem"})
if err != nil {
	return err
}
cfg, err := mint.ClientTLS(mint.ClientOptions{
	RootCAs:      roots,
	Certificates: clientStore, // for mutual TLS; leave out otherwise
})
transport := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}
```

`http.Transport` and `tls.Dial` fill in the server name from the address. **To connect to an IP address, set `ClientOptions.ServerName`**, to the name or the IP address the certificate is for; an IP address is not sent in the handshake, so mint cannot learn it from the connection, and it refuses to connect without a name. A proxy that balances over IP addresses builds one configuration per upstream service.

Set `SystemRoots` on the bundle to trust the public authorities as well. Without `RootCAs`, verification is the standard library's own.

### Take certificates from somewhere else

`Source` returns PEM from memory: from Consul, Vault or your own issuer. It is called at every interval and on `Reload`, and the set is replaced when the result changes:

```go
var current atomic.Pointer[[]mint.KeyPair] // updated by your code

store, err := mint.New(mint.Config{
	Source: func() ([]mint.KeyPair, error) { return *current.Load(), nil },
})
```

Keep a slow fetch out of `Source`: fetch in your own goroutine and let `Source` return the last result.

### Watch expiry

```go
store, err := mint.New(mint.Config{
	CertFile:      "tls.crt",
	KeyFile:       "tls.key",
	ExpiryWarning: 14 * 24 * time.Hour,
	OnExpiring: func(c mint.Certificate) {
		slog.Error("certificate expires soon", "names", c.Names, "not_after", c.NotAfter)
	},
})

for _, c := range store.Certificates() {
	metrics.Set(c.Source, time.Until(c.NotAfter).Seconds())
}
```

Each certificate is reported when it is loaded and then once a day while `Run` runs. The default window is 30 days; shorten it for certificates that live only days, such as those of a mesh.

### Configure from the environment or a file

`Config` and `BundleConfig` work with [conf](https://github.com/luminyra/conf):

```go
type Config struct {
	TLS      mint.Config       `toml:"tls" env:"TLS"`             // APP_TLS_CERT_FILE, APP_TLS_KEY_FILE
	ClientCA mint.BundleConfig `toml:"client_ca" env:"CLIENT"`    // APP_CLIENT_CA_FILE
}
```

```toml
[tls]
cert_file = "/etc/tls/tls.crt"
key_file = "/etc/tls/tls.key"
reload_interval = "10s"

[[tls.certificates]]
cert_file = "/etc/tls/shop/tls.crt"
key_file = "/etc/tls/shop/tls.key"
```

A section left empty passes `Validate`, so TLS can be optional; `New` and `NewBundle` reject it.

### Make certificates for tests

```go
ca, err := mint.NewCA("test CA")
pair, err := ca.Issue(mint.Leaf{Hosts: []string{"api.test", "127.0.0.1", "spiffe://test/api"}})
expired, err := ca.Issue(mint.Leaf{Hosts: []string{"api.test"}, TTL: -time.Hour})
os.WriteFile("ca.pem", ca.PEM(), 0o644)
os.WriteFile("tls.crt", pair.Cert, 0o644)
os.WriteFile("tls.key", pair.Key, 0o600)
```

The authority's key stays in memory. This is a development helper, not a way to run a production authority.

## How it works

**Selection.** The server name is compared without case and without a trailing dot, first with exact names, then with a wildcard, which covers one label: `*.example.com` matches `www.example.com` but not `example.com` or `a.b.example.com`. A name that matches nothing, and a client that sends none, gets the first configured certificate, along with any other that has the same DNS names. Among several candidates, unexpired ones come first (`Run` re-ranks them when one expires, even if the files have not changed), then ECDSA and Ed25519 before RSA, then configuration order, and the first that `ClientHelloInfo.SupportsCertificate` accepts is served. If the client supports none of the exact matches, the wildcard matches are tried.

A client is offered the first certificate the server accepts, by signature algorithm and authority. If none matches the server's list of authorities, for example because a file lacks its intermediate, the first usable one is sent and the server decides.

**Reloading.** Every `Interval`, `Run` reads all the files and compares their SHA-256 with the previous attempt. Reading follows symlinks, so the atomic swap Kubernetes uses for secrets is seen. A changed set is parsed as a whole: every pair must load and match, or nothing changes. When a set fails to parse, it is read once more right away: if the content changed in between, such as a certificate read before the Kubernetes swap and its key after it, the new content is parsed instead and no failure is reported. A file read between the two writes of a renewal that is still in progress fails once, is reported once, and loads on a later check. One broken pair therefore also holds back the other renewals until it is fixed.

Replace files by renaming a complete file over the old one. mint rejects a PEM block without an end, but a chain cut exactly between two certificates looks complete until the next check.

The current set sits behind an `atomic.Pointer`, so handshakes never wait for a reload.

**Server verification of clients** is the standard library's. With `ClientCAs`, `GetConfigForClient` gives each handshake a copy of your configuration holding the current pool; the copy is made once per reload, not per handshake. For that reason, changes to a clone of the returned `Config` do not reach handshakes. A client resuming a session is checked against the current authorities too.

**Client verification of servers.** A `tls.Config` cannot swap its `RootCAs` while in use, so with a `Bundle` the configuration sets `InsecureSkipVerify` and `VerifyConnection` performs the whole check: the chain to a current authority, validity dates, server authentication usage and the server name. It runs on resumed sessions as well. As a consequence `ConnectionState.VerifiedChains` is empty on the client; do not replace `VerifyConnection`, but add your own checks through `Base.VerifyConnection`, which runs after mint's.

Removing an authority affects new handshakes. Connections already open stay open.

## Performance

Measured with the benchmarks in this repository (`make bench`; Go 1.27.3, darwin/arm64, Apple M4; median of 10 runs). Run them on your hardware for numbers that matter to you.

| Operation | Time | Allocations |
| --- | --- | --- |
| `GetCertificate`, exact name | 22 ns | 0 |
| `GetCertificate`, wildcard | 22 ns | 0 |
| `GetCertificate`, default | 21 ns | 0 |
| `GetCertificate`, ECDSA and RSA for the name | 50 ns | 2 (16 B) |
| `GetConfigForClient`, with `ClientCAs` | 2 ns | 0 |

The last row is what reloadable client authorities add to a handshake, which itself takes hundreds of microseconds.

## API at a glance

| Task | API |
| --- | --- |
| Load certificates | `New(Config)`, `Files`, `KeyPair` |
| Pick a certificate | `Store.GetCertificate`, `Store.GetClientCertificate` |
| Load authorities | `NewBundle(BundleConfig)`, `Bundle.Pool` |
| Reload | `Run(ctx)`, `Reload()` on `Store` and `Bundle` |
| Configure a server | `ServerTLS(ServerOptions)` |
| Configure a client | `ClientTLS(ClientOptions)` |
| Inspect | `Store.Certificates`, `Bundle.Certificates`, `Certificate`, `KeyType` |
| Check settings | `Config.Validate`, `BundleConfig.Validate` |
| Create certificates for tests | `NewCA`, `CA.Intermediate`, `CA.Issue(Leaf)`, `CA.PEM` |

## Works with

- [srv](https://github.com/luminyra/srv): `Run` is a worker.
- [conf](https://github.com/luminyra/conf): `Config` and `BundleConfig` load from the environment and files.
- [trans](https://github.com/luminyra/trans) and `net/http`, gRPC: they take the `*tls.Config`.

## Versioning

mint follows [semantic versioning](https://semver.org). Until v1.0.0, a minor release may change the API; every change is listed in the [changelog](CHANGELOG.md). It supports the two most recent Go releases, starting with Go 1.27.

## Contributing

Questions, bug reports and pull requests are welcome. See the [contributing guide](https://github.com/luminyra/.github/blob/main/CONTRIBUTING.md), and report security issues as described in the [security policy](https://github.com/luminyra/.github/blob/main/SECURITY.md).

mint is released under the [MIT License](LICENSE).
