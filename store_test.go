package mint

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// hello builds what a modern client sends; schemes limit what it can verify.
func hello(name string, schemes ...tls.SignatureScheme) *tls.ClientHelloInfo {
	if len(schemes) == 0 {
		schemes = []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.Ed25519}
	}
	return &tls.ClientHelloInfo{
		ServerName:        name,
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  schemes,
		SupportedCurves:   []tls.CurveID{tls.CurveP256},
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
	}
}

func TestSelection(t *testing.T) {
	ca := newAuthority(t, "CA")
	leaf := func(cn string, kind KeyType, hosts ...string) KeyPair {
		return issue(t, ca, Leaf{CommonName: cn, KeyType: kind, Hosts: hosts})
	}
	s := storeOf(t,
		leaf("default-rsa", RSA, "default.test"),
		leaf("default-ecdsa", ECDSA, "Default.test"),
		leaf("wild-ecdsa", ECDSA, "*.example.test"),
		leaf("api-rsa", RSA, "api.example.test"),
		leaf("ed", Ed25519, "ed.test"),
	)
	rsaOnly := []tls.SignatureScheme{tls.PSSWithSHA256}
	tests := []struct {
		name    string
		schemes []tls.SignatureScheme
		want    string
	}{
		{name: "", want: "default-ecdsa"},
		{name: "unknown.test", want: "default-ecdsa"},
		{name: "unknown.test", schemes: rsaOnly, want: "default-rsa"},
		{name: "DEFAULT.test.", want: "default-ecdsa"},
		{name: "default.test", schemes: rsaOnly, want: "default-rsa"},
		{name: "www.example.test", want: "wild-ecdsa"},
		{name: "a.b.example.test", want: "default-ecdsa"}, // one label only
		{name: "example.test", want: "default-ecdsa"},
		{name: ".example.test", want: "default-ecdsa"},
		{name: "api.example.test", schemes: rsaOnly, want: "api-rsa"},
		// The exact certificate is RSA; an ECDSA-only client gets the wildcard.
		{name: "api.example.test", schemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, want: "wild-ecdsa"},
		{name: "api.example.test", want: "api-rsa"},
		{name: "ed.test", want: "ed"},
		// Nothing fits: the handshake reports it.
		{name: "api.example.test", schemes: []tls.SignatureScheme{tls.PKCS1WithSHA1}, want: "api-rsa"},
	}
	for _, tt := range tests {
		cert, err := s.GetCertificate(hello(tt.name, tt.schemes...))
		if err != nil {
			t.Fatal(err)
		}
		if got := cert.Leaf.Subject.CommonName; got != tt.want {
			t.Errorf("%q %v: got %s, want %s", tt.name, tt.schemes, got, tt.want)
		}
	}

	var defaults []string
	for _, c := range s.Certificates() {
		if c.Default {
			defaults = append(defaults, c.KeyType.String())
		}
	}
	if !slices.Equal(defaults, []string{"RSA", "ECDSA"}) {
		t.Error("defaults:", defaults)
	}
}

func TestExpiredIsLastChoice(t *testing.T) {
	ca := newAuthority(t, "CA")
	s := storeOf(t,
		issue(t, ca, Leaf{CommonName: "old", Hosts: []string{"a.test"}, TTL: -time.Hour}),
		issue(t, ca, Leaf{CommonName: "new", Hosts: []string{"a.test"}}),
	)
	cert := must(s.GetCertificate(hello("a.test")))
	if cert.Leaf.Subject.CommonName != "new" {
		t.Error("served the expired certificate")
	}
}

func TestClientCertificate(t *testing.T) {
	ca, other := newAuthority(t, "CA"), newAuthority(t, "other")
	s := storeOf(t, issue(t, ca, Leaf{CommonName: "a"}), issue(t, other, Leaf{CommonName: "b", KeyType: RSA}))
	request := func(issuer *CA, schemes ...tls.SignatureScheme) *tls.CertificateRequestInfo {
		req := &tls.CertificateRequestInfo{Version: tls.VersionTLS13, SignatureSchemes: schemes}
		if issuer != nil {
			req.AcceptableCAs = [][]byte{issuer.cert.RawSubject}
		}
		return req
	}
	all := []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256}
	for name, tt := range map[string]struct {
		req  *tls.CertificateRequestInfo
		want string
	}{
		"any":          {request(nil, all...), "a"},
		"by authority": {request(other, all...), "b"},
		"by algorithm": {request(nil, tls.PSSWithSHA256), "b"},
		"unknown CA":   {request(newAuthority(t, "third"), all...), "a"},
		"nothing":      {request(nil, tls.Ed25519), ""},
	} {
		cert := must(s.GetClientCertificate(tt.req))
		got := ""
		if cert.Leaf != nil {
			got = cert.Leaf.Subject.CommonName
		}
		if got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	ca := newAuthority(t, "CA")
	a := issue(t, ca, Leaf{Hosts: []string{"a.test"}})
	b := issue(t, ca, Leaf{Hosts: []string{"b.test"}})
	dir := t.TempDir()
	good := writePair(t, dir, "a", a)
	half := writePair(t, dir, "half", KeyPair{append(slices.Clone(a.Cert), ca.PEM()[:80]...), a.Key})
	mixed := writePair(t, dir, "mixed", KeyPair{append([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n"), a.Cert...), a.Key})
	mismatch := writePair(t, dir, "mismatch", KeyPair{a.Cert, b.Key})
	badChain := writePair(t, dir, "chain", KeyPair{
		append(slices.Clone(a.Cert), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"...), a.Key})
	failing := errors.New("vault is sealed")

	for name, cfg := range map[string]Config{
		"nothing":      {},
		"invalid":      {CertFile: good.CertFile},
		"missing":      {CertFile: filepath.Join(dir, "no"), KeyFile: good.KeyFile},
		"half written": {Certificates: []Files{half}},
		"broken block": {Certificates: []Files{mixed}},
		"mismatch":     {Certificates: []Files{good, mismatch}},
		"bad chain":    {Certificates: []Files{badChain}},
		"empty source": {Source: func() ([]KeyPair, error) { return nil, nil }},
		"source":       {Source: func() ([]KeyPair, error) { return nil, failing }},
	} {
		if _, err := New(cfg); err == nil || !strings.HasPrefix(err.Error(), "mint: ") {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, cfg := range map[string]BundleConfig{
		"nothing": {},
		"invalid": {Files: []string{""}},
		"missing": {File: filepath.Join(dir, "no")},
		"empty":   {Source: func() ([]byte, error) { return []byte("\n"), nil }},
		"a key":   {Source: func() ([]byte, error) { return a.Key, nil }},
		"half":    {Files: []string{half.CertFile}},
		"garbage": {Files: []string{badChain.CertFile}},
		"source":  {Source: func() ([]byte, error) { return nil, failing }},
	} {
		if _, err := NewBundle(cfg); err == nil || !strings.HasPrefix(err.Error(), "mint: ") {
			t.Errorf("bundle %s: %v", name, err)
		}
	}
	if err := (Config{Certificates: []Files{{}}, Interval: -1}).Validate(); err == nil {
		t.Error("Validate")
	}
	if err := (BundleConfig{Interval: -1}).Validate(); err == nil {
		t.Error("Validate")
	}
	if err := (Config{}).Validate(); err != nil {
		t.Error(err)
	}
}

func commonName(t testing.TB, s *Store) string {
	t.Helper()
	return must(s.GetCertificate(hello("a.test"))).Leaf.Subject.CommonName
}

// kubeMount lays out a directory the way Kubernetes mounts a secret, and
// returns a function that swaps in new content.
func kubeMount(t testing.TB, dir string) func(KeyPair) {
	n := 0
	return func(pair KeyPair) {
		t.Helper()
		n++
		data := "..v" + string(rune('0'+n))
		if err := os.Mkdir(filepath.Join(dir, data), 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, data, "tls.crt"), pair.Cert)
		write(t, filepath.Join(dir, data, "tls.key"), pair.Key)
		tmp := filepath.Join(dir, "..tmp")
		if err := errors.Join(os.Symlink(data, tmp), os.Rename(tmp, filepath.Join(dir, "..data"))); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"tls.crt", "tls.key"} {
			if n == 1 {
				if err := os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func TestRun(t *testing.T) {
	ca := newAuthority(t, "CA")
	pair := func(cn string) KeyPair { return issue(t, ca, Leaf{CommonName: cn, Hosts: []string{"a.test"}}) }
	dir := t.TempDir()
	swap := kubeMount(t, dir)
	swap(pair("one"))

	reloads := make(chan error, 16)
	s, err := New(Config{
		CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key"),
		Interval: time.Millisecond, OnReload: func(err error) { reloads <- err },
		ExpiryWarning: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- s.Run(ctx) }()
	next := func() error {
		t.Helper()
		select {
		case err := <-reloads:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("no reload")
			return nil
		}
	}
	quiet := func() {
		t.Helper()
		select {
		case err := <-reloads:
			t.Fatal("unexpected reload:", err)
		case <-time.After(30 * time.Millisecond):
		}
	}
	quiet() // nothing changed

	two := pair("two")
	swap(two)
	if err := next(); err != nil || commonName(t, s) != "two" {
		t.Fatal(err, commonName(t, s))
	}

	// A new certificate next to the old key: rejected once, old set kept.
	three := pair("three")
	swap(KeyPair{three.Cert, two.Key})
	if err := next(); err == nil || commonName(t, s) != "two" {
		t.Fatal(err, commonName(t, s))
	}
	quiet()
	swap(three)
	if err := next(); err != nil || commonName(t, s) != "three" {
		t.Fatal(err, commonName(t, s))
	}

	// A file that disappears, then returns unchanged.
	key := filepath.Join(dir, "tls.key")
	if err := os.Rename(key, key+".bak"); err != nil {
		t.Fatal(err)
	}
	if err := next(); !errors.Is(err, os.ErrNotExist) || commonName(t, s) != "three" {
		t.Fatal(err)
	}
	quiet()
	if err := s.Reload(); err == nil {
		t.Fatal("Reload succeeded without a key")
	}
	if err := os.Rename(key+".bak", key); err != nil {
		t.Fatal(err)
	}
	if err := next(); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestBundleRunLogs(t *testing.T) {
	a, b := newAuthority(t, "a"), newAuthority(t, "b")
	path := filepath.Join(t.TempDir(), "ca.pem")
	write(t, path, a.PEM())
	logs := make(chan string, 16)
	logger := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) { logs <- string(p) }), nil))
	bundle, err := NewBundle(BundleConfig{File: path, Interval: time.Millisecond, Logger: logger, ExpiryWarning: -1})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- bundle.Run(ctx) }()
	wait := func(want string) {
		t.Helper()
		select {
		case line := <-logs:
			if !strings.Contains(line, want) {
				t.Fatal(line)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no log")
		}
	}
	replace := func(data []byte) { // atomically, so Run never sees it half written
		t.Helper()
		write(t, path+".tmp", data)
		if err := os.Rename(path+".tmp", path); err != nil {
			t.Fatal(err)
		}
	}
	replace(b.PEM())
	wait("certificates reloaded")
	if got := bundle.Certificates(); len(got) != 1 || got[0].Subject != "CN=b" {
		t.Fatal(got)
	}
	replace([]byte("junk"))
	wait("reload failed")
	if bundle.Certificates()[0].Subject != "CN=b" {
		t.Fatal("dropped the last good pool")
	}
	cancel()
	<-done
	if err := bundle.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

func TestExpiryWarnings(t *testing.T) {
	ca := newAuthority(t, "CA")
	inter := must(ca.Intermediate("inter"))
	soon := issue(t, ca, Leaf{Hosts: []string{"soon.test", "10.0.0.1", "spiffe://x/y"}, TTL: time.Hour})
	later := issue(t, inter, Leaf{Hosts: []string{"later.test"}, TTL: 90 * 24 * time.Hour})
	var warned []Certificate
	s, err := New(Config{
		Source:     func() ([]KeyPair, error) { return []KeyPair{soon, later}, nil },
		OnExpiring: func(c Certificate) { warned = append(warned, c) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(warned) != 1 || warned[0].Source != "source[0]" || len(warned[0].Names) != 3 {
		t.Fatal(warned)
	}
	warned[0].Names[0] = "changed"
	if s.Certificates()[0].Names[0] != "soon.test" {
		t.Error("Certificates shares Names")
	}
	s.w.checkExpiry()
	if len(warned) != 1 {
		t.Error("warned twice")
	}
	s.w.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	s.w.checkExpiry()
	if len(warned) != 2 {
		t.Error("not repeated after a day")
	}

	// The chain's earliest expiry counts.
	s.w.now = time.Now
	root := s.Certificates()[1]
	if root.NotAfter.After(inter.cert.NotAfter) {
		t.Error("NotAfter ignores the chain")
	}
	long := issue(t, inter, Leaf{Hosts: []string{"long.test"}, TTL: 10 * 365 * 24 * time.Hour})
	if got := storeOf(t, long).Certificates()[0].NotAfter; !got.Equal(inter.cert.NotAfter) {
		t.Error("NotAfter:", got)
	}

	// Without a callback the warning is logged, by the default logger.
	old := slog.Default()
	defer slog.SetDefault(old)
	var out strings.Builder
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	if _, err := New(Config{Source: func() ([]KeyPair, error) { return []KeyPair{soon}, nil }}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "expires soon") {
		t.Error(out.String())
	}
}

func TestIssueErrors(t *testing.T) {
	ca := newAuthority(t, "CA")
	for name, leaf := range map[string]Leaf{
		"empty":    {},
		"bad URI":  {Hosts: []string{"://"}},
		"bad type": {CommonName: "x", KeyType: 9},
		"bad name": {Hosts: []string{"é.test"}},
	} {
		if _, err := ca.Issue(leaf); err == nil {
			t.Error(name)
		}
	}
	if KeyType(9).String() != "KeyType(9)" || Ed25519.String() != "Ed25519" {
		t.Error("String")
	}
}

// A pair read across an update, a new certificate with the old key, is read
// again rather than reported as a failure.
func TestLoadRereadsTornPair(t *testing.T) {
	reads := [][][]byte{{[]byte("new"), []byte("old")}, {[]byte("new"), []byte("new")}}
	var w watcher[string]
	w.init(0, -1, nil)
	w.read = func() ([][]byte, error) {
		blobs := reads[0]
		if len(reads) > 1 {
			reads = reads[1:]
		}
		return blobs, nil
	}
	w.parse = func(blobs [][]byte) (string, []Certificate, error) {
		if string(blobs[0]) != string(blobs[1]) {
			return "", nil, errors.New("private key does not match")
		}
		return string(blobs[0]), nil, nil
	}
	if changed, err := w.load(false); !changed || err != nil {
		t.Fatal(changed, err)
	}
	if got := w.current.Load().value; got != "new" {
		t.Fatalf("value = %q, want new", got)
	}
	if changed, err := w.load(false); changed || err != nil {
		t.Fatal("unchanged material reloaded:", changed, err)
	}
}

// A certificate that expires while the files stay the same loses its
// preference to an unexpired one for the same name.
func TestExpiredCertificateLosesPreference(t *testing.T) {
	ca := newAuthority(t, "CA")
	soon := issue(t, ca, Leaf{CommonName: "soon", Hosts: []string{"a.test"}, TTL: time.Hour})
	later := issue(t, ca, Leaf{CommonName: "later", Hosts: []string{"a.test"}, TTL: 48 * time.Hour})
	s := storeOf(t, soon, later)
	hello := &tls.ClientHelloInfo{ServerName: "a.test"}
	if c, _ := s.GetCertificate(hello); c.Leaf.Subject.CommonName != "soon" {
		t.Fatalf("before expiry got %q, want soon", c.Leaf.Subject.CommonName)
	}
	s.w.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	s.w.checkExpiry()
	if c, _ := s.GetCertificate(hello); c.Leaf.Subject.CommonName != "later" {
		t.Fatalf("after expiry got %q, want later", c.Leaf.Subject.CommonName)
	}
}

// A read that fails once, as an open racing a link swap can, is retried.
func TestLoadRetriesFailedRead(t *testing.T) {
	failures := 1
	var w watcher[string]
	w.init(0, -1, nil)
	w.read = func() ([][]byte, error) {
		if failures > 0 {
			failures--
			return nil, errors.New("invalid argument")
		}
		return [][]byte{[]byte("ok")}, nil
	}
	w.parse = func(blobs [][]byte) (string, []Certificate, error) { return string(blobs[0]), nil, nil }
	if _, err := w.load(false); err != nil {
		t.Fatal(err)
	}
	if got := w.current.Load().value; got != "ok" {
		t.Fatalf("value = %q, want ok", got)
	}
}
