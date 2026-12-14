package mint

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"
)

// KeyType is the public key algorithm of a certificate.
type KeyType int

// Key types. The zero value is ECDSA.
const (
	ECDSA KeyType = iota
	RSA
	Ed25519
)

// String returns "ECDSA", "RSA" or "Ed25519".
func (k KeyType) String() string {
	switch k {
	case ECDSA:
		return "ECDSA"
	case RSA:
		return "RSA"
	case Ed25519:
		return "Ed25519"
	}
	return fmt.Sprintf("KeyType(%d)", int(k))
}

// Certificate describes a loaded certificate.
type Certificate struct {
	// Names are the DNS names, IP addresses and URIs the certificate is for.
	Names []string
	// Subject and Issuer are distinguished names.
	Subject, Issuer string
	// Serial is the serial number in decimal.
	Serial string
	// NotBefore is when the certificate becomes valid.
	NotBefore time.Time
	// NotAfter is when it stops being valid. For a certificate with a chain
	// it is the earliest expiry in the chain.
	NotAfter time.Time
	// KeyType is the certificate's public key algorithm.
	KeyType KeyType
	// Source is the file the certificate was read from, or "source[i]" for
	// one returned by a Source function.
	Source string
	// Default reports that a Store serves this certificate to clients that
	// ask for an unknown name or none.
	Default bool

	fingerprint [sha256.Size]byte
}

func describe(leaf *x509.Certificate, source string) Certificate {
	names := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	for _, uri := range leaf.URIs {
		names = append(names, uri.String())
	}
	kind := ECDSA
	switch leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
	case *rsa.PublicKey:
		kind = RSA
	case ed25519.PublicKey:
		kind = Ed25519
	}
	return Certificate{
		Names:       names,
		Subject:     leaf.Subject.String(),
		Issuer:      leaf.Issuer.String(),
		Serial:      leaf.SerialNumber.String(),
		NotBefore:   leaf.NotBefore,
		NotAfter:    leaf.NotAfter,
		KeyType:     kind,
		Source:      source,
		fingerprint: sha256.Sum256(leaf.Raw),
	}
}

func (c Certificate) clone() Certificate {
	c.Names = slices.Clone(c.Names)
	return c
}

var pemBegin = []byte("-----BEGIN")

// decodePEM returns the blocks of data. Text between blocks is allowed, but a
// block that does not end is an error: the file is probably half written.
func decodePEM(data []byte) ([]*pem.Block, error) {
	var blocks []*pem.Block
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			if bytes.Contains(data, pemBegin) {
				return nil, errors.New("incomplete or malformed PEM block")
			}
			return blocks, nil
		}
		// pem.Decode skips a broken block to reach the next one.
		if bytes.Count(data[:len(data)-len(rest)], pemBegin) > 1 {
			return nil, errors.New("incomplete or malformed PEM block")
		}
		blocks = append(blocks, block)
		data = rest
	}
}

// parseKeyPair parses a certificate chain and its key, and checks that they
// belong together.
func parseKeyPair(certPEM, keyPEM []byte, source string) (*tls.Certificate, Certificate, error) {
	if _, err := decodePEM(certPEM); err != nil {
		return nil, Certificate{}, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, Certificate{}, err
	}
	var info Certificate
	for i, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, Certificate{}, fmt.Errorf("certificate %d of the chain: %w", i+1, err)
		}
		if i == 0 {
			pair.Leaf = cert
			info = describe(cert, source)
		} else if cert.NotAfter.Before(info.NotAfter) {
			info.NotAfter = cert.NotAfter
		}
	}
	return &pair, info, nil
}

// parseBundle parses the certificate authorities in data.
func parseBundle(data []byte) ([]*x509.Certificate, error) {
	blocks, err := decodePEM(data)
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, errors.New("no certificate found")
	}
	certs := make([]*x509.Certificate, len(blocks))
	for i, block := range blocks {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		if certs[i], err = x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("certificate %d: %w", i+1, err)
		}
	}
	return certs, nil
}
