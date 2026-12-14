package mint

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync/atomic"
)

// ServerOptions configures [ServerTLS].
type ServerOptions struct {
	// Certificates provides the server certificate. It is required.
	Certificates *Store
	// ClientCAs turns on mutual TLS: clients must present a certificate that
	// one of these authorities signed for client authentication.
	ClientCAs *Bundle
	// OptionalClientCert also accepts clients that present no certificate. A
	// certificate that is presented is still verified.
	OptionalClientCert bool
	// Base holds further settings, such as MinVersion, NextProtos or a
	// VerifyConnection that authorizes the client. It is cloned. It must not
	// set certificates or client verification.
	Base *tls.Config
}

// ServerTLS returns the TLS configuration of a server. Unless Base says
// otherwise it requires TLS 1.2 or later and offers HTTP/2 and HTTP/1.1.
//
// With ClientCAs, every handshake uses a copy of the returned Config that
// holds the current authorities, so change settings through Base: changes made
// to a clone of the returned Config, such as the one an http.Server makes, do
// not reach handshakes.
func ServerTLS(o ServerOptions) (*tls.Config, error) {
	if o.Certificates == nil {
		return nil, errors.New("mint: ServerOptions.Certificates is required")
	}
	if o.OptionalClientCert && o.ClientCAs == nil {
		return nil, errors.New("mint: OptionalClientCert needs ClientCAs")
	}
	if o.ClientCAs != nil && o.ClientCAs.system {
		return nil, errors.New("mint: ClientCAs must not include the system roots")
	}
	cfg := &tls.Config{}
	if o.Base != nil {
		cfg = o.Base.Clone()
	}
	if len(cfg.Certificates) > 0 || cfg.GetCertificate != nil || cfg.GetConfigForClient != nil ||
		cfg.ClientCAs != nil || cfg.ClientAuth != tls.NoClientCert {
		return nil, errors.New("mint: ServerOptions.Base must not set certificates or client verification")
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if cfg.NextProtos == nil {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	cfg.GetCertificate = o.Certificates.GetCertificate
	if o.ClientCAs == nil {
		return cfg, nil
	}

	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	if o.OptionalClientCert {
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	// Trust nothing if a caller removes GetConfigForClient.
	cfg.ClientCAs = x509.NewCertPool()
	type cached struct {
		pool   *x509.CertPool
		config *tls.Config
	}
	var last atomic.Pointer[cached]
	cas := o.ClientCAs
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		pool := cas.Pool()
		if c := last.Load(); c != nil && c.pool == pool {
			return c.config, nil
		}
		next := cfg.Clone()
		next.GetConfigForClient = nil
		next.ClientCAs = pool
		last.Store(&cached{pool, next})
		return next, nil
	}
	return cfg, nil
}

// ClientOptions configures [ClientTLS].
type ClientOptions struct {
	// RootCAs verifies the server. Nil means the system roots, or
	// Base.RootCAs.
	RootCAs *Bundle
	// Certificates provides the client certificate for mutual TLS.
	Certificates *Store
	// ServerName is the name the server's certificate must match. Leave it
	// empty when the dialer sets it from the address, as http.Transport and
	// tls.Dial do. It is required with RootCAs to connect to an IP address.
	ServerName string
	// Base holds further settings, such as MinVersion, NextProtos or a
	// VerifyConnection that authorizes the server. It is cloned. It must not
	// set InsecureSkipVerify, or anything the other options set.
	Base *tls.Config
}

// ClientTLS returns the TLS configuration of a client. Unless Base says
// otherwise it requires TLS 1.2 or later.
//
// A tls.Config cannot replace its RootCAs while in use, so with RootCAs the
// result sets InsecureSkipVerify and does the whole verification, chain, expiry,
// key usage and name, in VerifyConnection against the current authorities. Do
// not replace its VerifyConnection. A connection without a name to verify
// fails. ConnectionState.VerifiedChains is empty on such connections.
func ClientTLS(o ClientOptions) (*tls.Config, error) {
	cfg := &tls.Config{}
	if o.Base != nil {
		cfg = o.Base.Clone()
	}
	if cfg.InsecureSkipVerify {
		return nil, errors.New("mint: ClientOptions.Base must not set InsecureSkipVerify")
	}
	if o.RootCAs != nil && (cfg.RootCAs != nil || cfg.EncryptedClientHelloConfigList != nil) {
		return nil, errors.New("mint: ClientOptions.Base must not set RootCAs or ECH with RootCAs")
	}
	if o.Certificates != nil && (len(cfg.Certificates) > 0 || cfg.GetClientCertificate != nil) {
		return nil, errors.New("mint: ClientOptions.Base must not set certificates with Certificates")
	}
	if o.ServerName != "" {
		cfg.ServerName = o.ServerName
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if o.Certificates != nil {
		cfg.GetClientCertificate = o.Certificates.GetClientCertificate
	}
	if o.RootCAs == nil {
		return cfg, nil
	}

	roots, fallback, now, next := o.RootCAs, cfg.ServerName, cfg.Time, cfg.VerifyConnection
	cfg.InsecureSkipVerify = true // VerifyConnection below replaces it in full
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		name := cs.ServerName // empty when dialing an IP address
		if name == "" {
			name = fallback
		}
		if name == "" {
			return errors.New("mint: no server name to verify; set ClientOptions.ServerName")
		}
		if len(cs.PeerCertificates) == 0 {
			return errors.New("mint: the server sent no certificate")
		}
		opts := x509.VerifyOptions{Roots: roots.Pool(), DNSName: name, Intermediates: x509.NewCertPool()}
		if now != nil {
			opts.CurrentTime = now()
		}
		for _, cert := range cs.PeerCertificates[1:] {
			opts.Intermediates.AddCert(cert)
		}
		if _, err := cs.PeerCertificates[0].Verify(opts); err != nil {
			return &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: err}
		}
		if next != nil {
			return next(cs)
		}
		return nil
	}
	return cfg, nil
}
