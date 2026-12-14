package mint

import (
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newAuthority(t testing.TB, name string) *CA {
	t.Helper()
	return must(NewCA(name))
}

func issue(t testing.TB, ca *CA, leaf Leaf) KeyPair {
	t.Helper()
	pair, err := ca.Issue(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func storeOf(t testing.TB, pairs ...KeyPair) *Store {
	t.Helper()
	s, err := New(Config{Source: func() ([]KeyPair, error) { return pairs, nil }, ExpiryWarning: -1})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func bundleOf(t testing.TB, cas ...*CA) *Bundle {
	t.Helper()
	var data []byte
	for _, ca := range cas {
		data = append(data, ca.PEM()...)
	}
	b, err := NewBundle(BundleConfig{Source: func() ([]byte, error) { return data, nil }, ExpiryWarning: -1})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func write(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writePair(t testing.TB, dir, name string, pair KeyPair) Files {
	t.Helper()
	f := Files{filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")}
	write(t, f.CertFile, pair.Cert)
	write(t, f.KeyFile, pair.Key)
	return f
}

type result struct {
	client, server       tls.ConnectionState
	clientErr, serverErr error
}

// handshake runs a real TLS connection and exchanges a byte each way, since a
// TLS 1.3 client learns that its certificate was refused only when it reads.
func handshake(t testing.TB, server, client *tls.Config) result {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var r result
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := ln.Accept()
		if err != nil {
			r.serverErr = err
			return
		}
		conn := tls.Server(raw, server)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if r.serverErr = conn.Handshake(); r.serverErr != nil {
			return
		}
		r.server = conn.ConnectionState()
		var b [1]byte
		if _, r.serverErr = io.ReadFull(conn, b[:]); r.serverErr != nil {
			return
		}
		_, r.serverErr = conn.Write(b[:])
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, client)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if r.clientErr = conn.Handshake(); r.clientErr == nil {
		var b [1]byte
		if _, r.clientErr = conn.Write(b[:]); r.clientErr == nil {
			_, r.clientErr = io.ReadFull(conn, b[:])
		}
		r.client = conn.ConnectionState()
	}
	conn.Close()
	<-done
	return r
}
