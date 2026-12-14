// Package mint manages TLS certificates for servers and clients.
//
// A [Store] holds certificate and key pairs, picks one by server name, and
// reloads them when their files change. A [Bundle] holds certificate
// authorities that reload the same way. [ServerTLS] and [ClientTLS] build
// *tls.Config values from them, for TLS and mutual TLS, so renewed
// certificates take effect on the next handshake without a restart:
//
//	store, err := mint.New(mint.Config{CertFile: "tls.crt", KeyFile: "tls.key"})
//	if err != nil {
//		return err
//	}
//	cfg, err := mint.ServerTLS(mint.ServerOptions{Certificates: store})
//
// Run store.Run in a goroutine, or as a srv.Worker, to watch the files.
// Reading the current certificate takes no lock.
//
// [NewCA] creates a certificate authority in memory and issues certificates
// from it, for tests and local runs.
package mint
