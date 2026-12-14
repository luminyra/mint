package mint

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

// CA is a certificate authority held in memory, for tests and local runs. It
// is not a way to run a production authority: the key is never stored or
// protected.
type CA struct {
	cert  *x509.Certificate
	key   crypto.Signer
	chain []byte // PEM of the intermediates to send, this CA first
}

// Leaf describes a certificate for [CA.Issue].
type Leaf struct {
	// Hosts are DNS names, wildcards included, IP addresses and URIs.
	Hosts []string
	// CommonName is the subject's common name. Empty means the first host.
	CommonName string
	// TTL is how long the certificate is valid. Zero means 24 hours. A
	// negative value makes a certificate that has already expired.
	TTL time.Duration
	// KeyType is the key to generate. The zero value is ECDSA P-256; RSA
	// keys have 2048 bits.
	KeyType KeyType
}

// NewCA creates a self-signed authority that is valid for a year.
func NewCA(name string) (*CA, error) { return newCA(name, nil) }

// Intermediate creates an authority signed by ca. Certificates it issues carry
// the intermediate after the leaf.
func (ca *CA) Intermediate(name string) (*CA, error) { return newCA(name, ca) }

func newCA(name string, parent *CA) (*CA, error) {
	key, err := generateKey(ECDSA)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	signer, issuer := key, template
	if parent != nil {
		signer, issuer = parent.key, parent.cert
	}
	der, err := sign(template, issuer, key.Public(), signer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	ca := &CA{cert: cert, key: key}
	if parent != nil {
		ca.chain = append(certPEM(der), parent.chain...)
	}
	return ca, nil
}

// PEM returns the authority's certificate, to put in a trust bundle.
func (ca *CA) PEM() []byte { return certPEM(ca.cert.Raw) }

// Issue creates a key and a certificate for it, usable by servers and clients.
func (ca *CA) Issue(leaf Leaf) (KeyPair, error) {
	name := leaf.CommonName
	if name == "" && len(leaf.Hosts) > 0 {
		name = leaf.Hosts[0]
	}
	if name == "" {
		return KeyPair{}, errors.New("mint: Leaf needs Hosts or a CommonName")
	}
	ttl := leaf.TTL
	if ttl == 0 {
		ttl = 24 * time.Hour
	}
	now := time.Now()
	end := now.Add(ttl)
	start := now.Add(-time.Hour)
	if ttl < 0 {
		start = end.Add(-time.Hour)
	}
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		NotBefore:   start,
		NotAfter:    end,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if leaf.KeyType == RSA {
		template.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	for _, host := range leaf.Hosts {
		switch {
		case net.ParseIP(host) != nil:
			template.IPAddresses = append(template.IPAddresses, net.ParseIP(host))
		case strings.Contains(host, "://"):
			uri, err := url.Parse(host)
			if err != nil {
				return KeyPair{}, fmt.Errorf("mint: host %q: %w", host, err)
			}
			template.URIs = append(template.URIs, uri)
		default:
			template.DNSNames = append(template.DNSNames, host)
		}
	}
	key, err := generateKey(leaf.KeyType)
	if err != nil {
		return KeyPair{}, err
	}
	der, err := sign(template, ca.cert, key.Public(), ca.key)
	if err != nil {
		return KeyPair{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return KeyPair{}, fmt.Errorf("mint: %w", err)
	}
	return KeyPair{
		Cert: append(certPEM(der), slices.Clone(ca.chain)...),
		Key:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

func generateKey(kind KeyType) (crypto.Signer, error) {
	switch kind {
	case ECDSA:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case RSA:
		return rsa.GenerateKey(rand.Reader, 2048)
	case Ed25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	}
	return nil, fmt.Errorf("mint: unknown %v", kind)
}

// sign issues a certificate with a random serial number.
func sign(template, issuer *x509.Certificate, public crypto.PublicKey, signer crypto.Signer) ([]byte, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, signer)
	if err != nil {
		return nil, fmt.Errorf("mint: %w", err)
	}
	return der, nil
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
