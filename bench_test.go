package mint

import "testing"

func BenchmarkGetCertificate(b *testing.B) {
	ca := newAuthority(b, "CA")
	exact := issue(b, ca, Leaf{Hosts: []string{"api.example.test"}})
	wild := issue(b, ca, Leaf{Hosts: []string{"*.example.org"}})
	rsa := issue(b, ca, Leaf{Hosts: []string{"dual.test"}, KeyType: RSA})
	ecdsa := issue(b, ca, Leaf{Hosts: []string{"dual.test"}})
	s := storeOf(b, exact, wild, rsa, ecdsa)
	for _, bench := range []struct{ name, host string }{
		{"Exact", "api.example.test"},
		{"Wildcard", "www.example.org"},
		{"Default", "unknown.test"},
		{"Dual", "dual.test"},
	} {
		b.Run(bench.name, func(b *testing.B) {
			h := hello(bench.host)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := s.GetCertificate(h); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The per-handshake cost of reloadable client authorities.
func BenchmarkGetConfigForClient(b *testing.B) {
	ca := newAuthority(b, "CA")
	cfg := must(ServerTLS(ServerOptions{
		Certificates: storeOf(b, issue(b, ca, Leaf{Hosts: []string{"api.test"}})),
		ClientCAs:    bundleOf(b, ca),
	}))
	h := hello("api.test")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := cfg.GetConfigForClient(h); err != nil {
			b.Fatal(err)
		}
	}
}
