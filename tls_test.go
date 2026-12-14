package mint

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"
)

type setup struct {
	ca, other *CA
	server    KeyPair
	client    KeyPair
}

func newSetup(t testing.TB) setup {
	ca := newAuthority(t, "test CA")
	return setup{
		ca:     ca,
		other:  newAuthority(t, "other CA"),
		server: issue(t, ca, Leaf{Hosts: []string{"api.test", "127.0.0.1"}}),
		client: issue(t, ca, Leaf{Hosts: []string{"spiffe://test/client"}}),
	}
}

func TestMutualTLS(t *testing.T) {
	s := newSetup(t)
	inter := must(s.ca.Intermediate("intermediate"))
	expired := issue(t, s.ca, Leaf{Hosts: []string{"api.test"}, TTL: -time.Hour})
	foreignClient := issue(t, s.other, Leaf{CommonName: "intruder"})
	expiredClient := issue(t, s.ca, Leaf{CommonName: "late", TTL: -time.Hour})

	tests := []struct {
		name       string
		serverCert KeyPair
		optional   bool
		clientCert *KeyPair
		roots      *CA
		serverName string
		clientWant string // substring of the client error
		serverWant string
		peer       bool
	}{
		{name: "ok", serverCert: s.server, clientCert: &s.client, roots: s.ca, serverName: "api.test", peer: true},
		{name: "ok by IP", serverCert: s.server, clientCert: &s.client, roots: s.ca, serverName: "127.0.0.1", peer: true},
		{name: "ok through an intermediate", serverCert: issue(t, inter, Leaf{Hosts: []string{"api.test"}}),
			clientCert: new(issue(t, inter, Leaf{CommonName: "c"})), roots: s.ca, serverName: "api.test", peer: true},
		{name: "wrong CA", serverCert: s.server, clientCert: &s.client, roots: s.other, serverName: "api.test",
			clientWant: "unknown authority", serverWant: "bad certificate"},
		{name: "wrong host", serverCert: s.server, clientCert: &s.client, roots: s.ca, serverName: "web.test",
			clientWant: "not web.test", serverWant: "bad certificate"},
		{name: "wrong IP", serverCert: s.server, clientCert: &s.client, roots: s.ca, serverName: "10.0.0.1",
			clientWant: "not 10.0.0.1", serverWant: "bad certificate"},
		{name: "expired server", serverCert: expired, clientCert: &s.client, roots: s.ca, serverName: "api.test",
			clientWant: "expired", serverWant: "bad certificate"},
		{name: "missing client cert", serverCert: s.server, roots: s.ca, serverName: "api.test",
			clientWant: "certificate required", serverWant: "didn't provide a certificate"},
		{name: "foreign client cert", serverCert: s.server, clientCert: &foreignClient, roots: s.ca, serverName: "api.test",
			clientWant: "unknown certificate authority", serverWant: "unknown authority"},
		{name: "expired client cert", serverCert: s.server, clientCert: &expiredClient, roots: s.ca, serverName: "api.test",
			clientWant: "expired certificate", serverWant: "expired"},
		{name: "optional, none", serverCert: s.server, optional: true, roots: s.ca, serverName: "api.test"},
		{name: "optional, good", serverCert: s.server, optional: true, clientCert: &s.client, roots: s.ca,
			serverName: "api.test", peer: true},
		{name: "optional, foreign", serverCert: s.server, optional: true, clientCert: &foreignClient, roots: s.ca,
			serverName: "api.test", clientWant: "unknown certificate authority", serverWant: "unknown authority"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, err := ServerTLS(ServerOptions{Certificates: storeOf(t, tt.serverCert),
				ClientCAs: bundleOf(t, s.ca), OptionalClientCert: tt.optional})
			if err != nil {
				t.Fatal(err)
			}
			opts := ClientOptions{RootCAs: bundleOf(t, tt.roots), ServerName: tt.serverName}
			if tt.clientCert != nil {
				opts.Certificates = storeOf(t, *tt.clientCert)
			}
			client, err := ClientTLS(opts)
			if err != nil {
				t.Fatal(err)
			}
			r := handshake(t, server, client)
			check := func(side string, err error, want string) {
				if want == "" && err != nil {
					t.Errorf("%s: %v", side, err)
				}
				if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
					t.Errorf("%s error = %v, want %q", side, err, want)
				}
			}
			check("client", r.clientErr, tt.clientWant)
			check("server", r.serverErr, tt.serverWant)
			if tt.peer && len(r.server.VerifiedChains) == 0 {
				t.Errorf("chains = %d", len(r.server.VerifiedChains))
			}
		})
	}
}

func TestServerNameFromDialer(t *testing.T) {
	s := newSetup(t)
	server := must(ServerTLS(ServerOptions{Certificates: storeOf(t, s.server)}))
	client := must(ClientTLS(ClientOptions{RootCAs: bundleOf(t, s.ca)}))

	// Without a name nothing is verified, so the connection must fail.
	if r := handshake(t, server, client); r.clientErr == nil || !strings.Contains(r.clientErr.Error(), "no server name") {
		t.Errorf("no name: %v", r.clientErr)
	}
	// A dialer such as http.Transport sets ServerName on a clone.
	for name, ok := range map[string]bool{"api.test": true, "web.test": false} {
		c := client.Clone()
		c.ServerName = name
		c.NextProtos = []string{"h2"}
		r := handshake(t, server, c)
		if (r.clientErr == nil) != ok {
			t.Errorf("%s: %v", name, r.clientErr)
		}
		if ok && r.client.NegotiatedProtocol != "h2" {
			t.Errorf("protocol = %q", r.client.NegotiatedProtocol)
		}
		if !ok {
			if _, ok := errors.AsType[*tls.CertificateVerificationError](r.clientErr); !ok {
				t.Errorf("error type = %T", r.clientErr)
			}
		}
	}
}

func TestSystemAndBaseRoots(t *testing.T) {
	s := newSetup(t)
	server := must(ServerTLS(ServerOptions{Certificates: storeOf(t, s.server)}))

	// Without a bundle the standard verification applies.
	system := must(ClientTLS(ClientOptions{ServerName: "api.test"}))
	if r := handshake(t, server, system); r.clientErr == nil {
		t.Error("system roots accepted a private CA")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.ca.PEM())
	base := must(ClientTLS(ClientOptions{ServerName: "api.test", Base: &tls.Config{RootCAs: pool}}))
	if r := handshake(t, server, base); r.clientErr != nil || len(r.client.VerifiedChains) == 0 {
		t.Error(r.clientErr)
	}

	added, err := NewBundle(BundleConfig{SystemRoots: true, Source: func() ([]byte, error) { return s.ca.PEM(), nil }})
	if err != nil {
		t.Fatal(err)
	}
	client := must(ClientTLS(ClientOptions{ServerName: "api.test", RootCAs: added}))
	if r := handshake(t, server, client); r.clientErr != nil {
		t.Error(r.clientErr)
	}
	if _, err := ServerTLS(ServerOptions{Certificates: storeOf(t, s.server), ClientCAs: added}); err == nil {
		t.Error("ServerTLS accepted system roots")
	}
}

func TestExtraVerification(t *testing.T) {
	s := newSetup(t)
	denied := errors.New("denied")
	server := must(ServerTLS(ServerOptions{Certificates: storeOf(t, s.server)}))
	client := must(ClientTLS(ClientOptions{
		ServerName: "api.test", RootCAs: bundleOf(t, s.ca),
		Base: &tls.Config{Time: time.Now, VerifyConnection: func(tls.ConnectionState) error { return denied }},
	}))
	if r := handshake(t, server, client); !errors.Is(r.clientErr, denied) {
		t.Error(r.clientErr)
	}
	// The connection state of a server that sends nothing cannot occur on the
	// wire, so check it directly.
	if err := client.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Error("accepted a connection without certificates")
	}
}

// Rotating the authorities must apply to the next handshake, including one
// that would resume an earlier session.
func TestRotationAndResumption(t *testing.T) {
	s := newSetup(t)
	serverCAs, clientCAs := s.ca.PEM(), s.ca.PEM()
	source := func(p *[]byte) *Bundle {
		return must(NewBundle(BundleConfig{Source: func() ([]byte, error) { return *p, nil }}))
	}
	trustedByServer, trustedByClient := source(&serverCAs), source(&clientCAs)
	server := must(ServerTLS(ServerOptions{Certificates: storeOf(t, s.server), ClientCAs: trustedByServer}))
	client := must(ClientTLS(ClientOptions{
		ServerName: "api.test", RootCAs: trustedByClient, Certificates: storeOf(t, s.client),
		Base: &tls.Config{ClientSessionCache: tls.NewLRUClientSessionCache(4)},
	}))
	connect := func(resumed bool) {
		t.Helper()
		r := handshake(t, server, client)
		if r.clientErr != nil || r.serverErr != nil || r.client.DidResume != resumed {
			t.Fatalf("client %v, server %v, resumed %v", r.clientErr, r.serverErr, r.client.DidResume)
		}
	}
	connect(false)
	connect(true)

	clientCAs = s.other.PEM()
	if err := trustedByClient.Reload(); err != nil {
		t.Fatal(err)
	}
	if r := handshake(t, server, client); r.clientErr == nil {
		t.Fatal("client resumed a session with an authority it no longer trusts")
	}
	clientCAs = s.ca.PEM()
	if err := trustedByClient.Reload(); err != nil {
		t.Fatal(err)
	}
	connect(false)

	serverCAs = s.other.PEM()
	if err := trustedByServer.Reload(); err != nil {
		t.Fatal(err)
	}
	if r := handshake(t, server, client); r.serverErr == nil {
		t.Fatal("server resumed a session with an authority it no longer trusts")
	}
}

func TestOptionErrors(t *testing.T) {
	s := newSetup(t)
	store, bundle := storeOf(t, s.server), bundleOf(t, s.ca)
	pool := x509.NewCertPool()
	for name, o := range map[string]ServerOptions{
		"no store":         {},
		"optional, no CAs": {Certificates: store, OptionalClientCert: true},
		"base certificate": {Certificates: store, Base: &tls.Config{Certificates: []tls.Certificate{{}}}},
		"base client auth": {Certificates: store, Base: &tls.Config{ClientAuth: tls.RequireAnyClientCert}},
		"base client CAs":  {Certificates: store, Base: &tls.Config{ClientCAs: pool}},
	} {
		if _, err := ServerTLS(o); err == nil {
			t.Error("server:", name)
		}
	}
	for name, o := range map[string]ClientOptions{
		"insecure":         {Base: &tls.Config{InsecureSkipVerify: true}},
		"two roots":        {RootCAs: bundle, Base: &tls.Config{RootCAs: pool}},
		"ECH":              {RootCAs: bundle, Base: &tls.Config{EncryptedClientHelloConfigList: []byte{1}}},
		"two certificates": {Certificates: store, Base: &tls.Config{Certificates: []tls.Certificate{{}}}},
		"two cert getters": {Certificates: store, Base: &tls.Config{GetClientCertificate: store.GetClientCertificate}},
	} {
		if _, err := ClientTLS(o); err == nil {
			t.Error("client:", name)
		}
	}
	cfg := must(ServerTLS(ServerOptions{Certificates: store, Base: &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}}))
	if cfg.MinVersion != tls.VersionTLS13 || cfg.NextProtos[0] != "http/1.1" {
		t.Error("Base not kept")
	}
}
