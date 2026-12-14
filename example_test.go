package mint_test

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/luminyra/mint"
)

// check keeps the examples short; a program would return its errors.
func check[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

// A server that requires client certificates, and a client that has one.
func Example() {
	ca := check(mint.NewCA("dev CA"))
	serverPair := check(ca.Issue(mint.Leaf{Hosts: []string{"api.internal"}}))
	clientPair := check(ca.Issue(mint.Leaf{Hosts: []string{"spiffe://shop/orders"}, CommonName: "orders"}))

	roots := check(mint.NewBundle(mint.BundleConfig{
		Source: func() ([]byte, error) { return ca.PEM(), nil },
	}))
	store := func(pair mint.KeyPair) *mint.Store {
		return check(mint.New(mint.Config{
			Source:        func() ([]mint.KeyPair, error) { return []mint.KeyPair{pair}, nil },
			ExpiryWarning: -1, // these certificates live for a day
		}))
	}

	serverTLS := check(mint.ServerTLS(mint.ServerOptions{Certificates: store(serverPair), ClientCAs: roots}))
	server := &http.Server{
		TLSConfig: serverTLS,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "hello %s over %s", r.TLS.PeerCertificates[0].Subject.CommonName, r.Proto)
		}),
	}
	listener := check(net.Listen("tcp", "127.0.0.1:0"))
	go server.ServeTLS(listener, "", "")
	defer server.Close()

	clientTLS := check(mint.ClientTLS(mint.ClientOptions{
		RootCAs:      roots,
		Certificates: store(clientPair),
		ServerName:   "api.internal", // we dial an IP address
	}))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS, ForceAttemptHTTP2: true}}
	res := check(client.Get("https://" + listener.Addr().String()))
	defer res.Body.Close()
	fmt.Println(string(check(io.ReadAll(res.Body))))
	// Output: hello orders over HTTP/2.0
}

func ExampleStore_Certificates() {
	ca := check(mint.NewCA("dev CA"))
	pair := check(ca.Issue(mint.Leaf{Hosts: []string{"api.example.com", "*.api.example.com"}, TTL: time.Hour}))
	store := check(mint.New(mint.Config{
		Source: func() ([]mint.KeyPair, error) { return []mint.KeyPair{pair}, nil },
		OnExpiring: func(c mint.Certificate) {
			fmt.Println("renew", c.Names[0])
		},
	}))
	for _, c := range store.Certificates() {
		fmt.Println(c.Names, c.KeyType, c.Issuer, c.Default)
	}
	// Output:
	// renew api.example.com
	// [api.example.com *.api.example.com] ECDSA CN=dev CA true
}
