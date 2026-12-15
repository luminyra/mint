package mint

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// Files names the PEM files of one certificate and its private key.
type Files struct {
	// CertFile holds the certificate, followed by its intermediates.
	CertFile string `json:"cert_file" toml:"cert_file"`
	// KeyFile holds the private key.
	KeyFile string `json:"key_file" toml:"key_file"`
}

// KeyPair is one certificate chain and its private key, both PEM encoded.
type KeyPair struct {
	Cert []byte
	Key  []byte
}

// Config configures a [Store]. Certificates are taken from CertFile and
// KeyFile, then Certificates, then Source; the first one is the default.
type Config struct {
	// CertFile and KeyFile name one pair. Set both or neither.
	CertFile string `json:"cert_file" toml:"cert_file" env:"CERT_FILE" usage:"PEM certificate chain"`
	KeyFile  string `json:"key_file" toml:"key_file" env:"KEY_FILE" usage:"PEM private key"`
	// Certificates names further pairs.
	Certificates []Files `json:"certificates" toml:"certificates"`
	// Source returns pairs held in memory. It is called at every load, so it
	// can return different pairs over time. It must be safe to call from the
	// goroutine running Run and from callers of Reload, one at a time.
	Source func() ([]KeyPair, error) `json:"-" toml:"-" env:"-"`

	// Interval is how often Run looks for changes. Zero means 10 seconds.
	Interval time.Duration `json:"reload_interval" toml:"reload_interval" env:"RELOAD_INTERVAL" default:"10s"`
	// ExpiryWarning is how long before expiry a certificate is reported.
	// Zero means 30 days; a negative value turns the warnings off.
	ExpiryWarning time.Duration `json:"expiry_warning" toml:"expiry_warning" env:"EXPIRY_WARNING" default:"720h"`

	// OnReload is called by Run after it loads changed material: with nil
	// when the new set is in use, or with the reason it was rejected. When
	// nil, the outcome is logged.
	OnReload func(error) `json:"-" toml:"-" env:"-"`
	// OnExpiring is called for each certificate within ExpiryWarning of
	// expiry, or past it, at most once a day. When nil, a warning is logged.
	OnExpiring func(Certificate) `json:"-" toml:"-" env:"-"`
	// Logger receives what the nil callbacks would. Nil means slog.Default.
	Logger *slog.Logger `json:"-" toml:"-" env:"-"`
}

// Validate reports settings that cannot work. A zero Config is valid, so that
// an unused section of a larger configuration passes; [New] rejects it.
func (c Config) Validate() error {
	var errs []error
	if (c.CertFile == "") != (c.KeyFile == "") {
		errs = append(errs, errors.New("mint: CertFile and KeyFile must be set together"))
	}
	for i, f := range c.Certificates {
		if f.CertFile == "" || f.KeyFile == "" {
			errs = append(errs, fmt.Errorf("mint: Certificates[%d] needs CertFile and KeyFile", i))
		}
	}
	if c.Interval < 0 {
		errs = append(errs, errors.New("mint: Interval must not be negative"))
	}
	return errors.Join(errs...)
}

// Store holds certificate and key pairs and picks one for each handshake. It
// is safe for concurrent use; reading it takes no lock.
type Store struct {
	w watcher[*index]
}

// index is an immutable view of the loaded pairs.
type index struct {
	all      []*tls.Certificate
	exact    map[string][]*tls.Certificate // by lower-case DNS name
	wildcard map[string][]*tls.Certificate // by suffix, as ".example.com"
	fallback []*tls.Certificate            // for unknown names
}

// New loads the pairs of cfg. It fails if any of them cannot be loaded, or if
// there are none.
func New(cfg Config) (*Store, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	files := slices.Clone(cfg.Certificates)
	if cfg.CertFile != "" {
		files = slices.Insert(files, 0, Files{cfg.CertFile, cfg.KeyFile})
	}
	if len(files) == 0 && cfg.Source == nil {
		return nil, errors.New("mint: no certificates configured")
	}
	paths := make([]string, 0, 2*len(files))
	for _, f := range files {
		paths = append(paths, f.CertFile, f.KeyFile)
	}
	source := cfg.Source

	s := &Store{}
	s.w.init(cfg.Interval, cfg.ExpiryWarning, cfg.Logger)
	s.w.onReload, s.w.onExpiring = cfg.OnReload, cfg.OnExpiring
	s.w.read = func() ([][]byte, error) {
		blobs, err := readFiles(paths)
		if err != nil {
			return nil, fmt.Errorf("mint: %w", err)
		}
		if source != nil {
			pairs, err := source()
			if err != nil {
				return nil, fmt.Errorf("mint: source: %w", err)
			}
			for _, p := range pairs {
				blobs = append(blobs, p.Cert, p.Key)
			}
		}
		return blobs, nil
	}
	s.w.parse = func(blobs [][]byte) (*index, []Certificate, error) {
		return buildIndex(files, blobs, s.w.now())
	}
	if err := s.w.reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// buildIndex parses blobs, which alternate between certificate and key: first
// those of files, then those of the source.
func buildIndex(files []Files, blobs [][]byte, now time.Time) (*index, []Certificate, error) {
	n := len(blobs) / 2
	if n == 0 {
		return nil, nil, errors.New("mint: the source returned no certificates")
	}
	ix := &index{
		all:      make([]*tls.Certificate, n),
		exact:    map[string][]*tls.Certificate{},
		wildcard: map[string][]*tls.Certificate{},
	}
	infos := make([]Certificate, n)
	for i := range n {
		source := fmt.Sprintf("source[%d]", i-len(files))
		if i < len(files) {
			source = files[i].CertFile
		}
		cert, info, err := parseKeyPair(blobs[2*i], blobs[2*i+1], source)
		if err != nil {
			return nil, nil, fmt.Errorf("mint: %s: %w", source, err)
		}
		ix.all[i], infos[i] = cert, info
	}

	// Preference among certificates for the same name: unexpired first, then
	// ECDSA and Ed25519 before RSA, then configuration order.
	rank := map[*tls.Certificate]int{}
	for i, cert := range ix.all {
		if infos[i].KeyType == RSA {
			rank[cert] = 1
		}
		if now.After(infos[i].NotAfter) {
			rank[cert] += 2
		}
	}
	ordered := slices.Clone(ix.all)
	slices.SortStableFunc(ordered, func(a, b *tls.Certificate) int { return rank[a] - rank[b] })

	for _, cert := range ordered {
		for _, name := range cert.Leaf.DNSNames {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			m, key := ix.exact, name
			if strings.HasPrefix(name, "*.") {
				m, key = ix.wildcard, name[1:]
			}
			if !slices.Contains(m[key], cert) {
				m[key] = append(m[key], cert)
			}
		}
	}

	// The default is the first pair, plus any other with the same names, such
	// as its RSA or ECDSA twin.
	names := sortedNames(ix.all[0])
	for _, cert := range ordered {
		if cert == ix.all[0] || slices.Equal(sortedNames(cert), names) && len(names) > 0 {
			ix.fallback = append(ix.fallback, cert)
		}
	}
	for i, cert := range ix.all {
		infos[i].Default = slices.Contains(ix.fallback, cert)
	}
	return ix, infos, nil
}

func sortedNames(cert *tls.Certificate) []string {
	names := slices.Clone(cert.Leaf.DNSNames)
	for i, name := range names {
		names[i] = strings.ToLower(name)
	}
	slices.Sort(names)
	return names
}

// GetCertificate returns the certificate for a server handshake, for
// tls.Config.GetCertificate. It prefers an exact match of the server name,
// then a wildcard one, then the default. Among several certificates for a name
// it returns the first the client supports.
func (s *Store) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	ix := s.w.current.Load().value
	var exact, wild []*tls.Certificate
	if name := hello.ServerName; name != "" {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		exact = ix.exact[name]
		if dot := strings.IndexByte(name, '.'); dot > 0 {
			wild = ix.wildcard[name[dot:]]
		}
	}
	if exact == nil {
		exact, wild = wild, nil
	}
	if exact == nil {
		exact = ix.fallback
	}
	if len(exact) == 1 && wild == nil {
		return exact[0], nil
	}
	// The name is already matched. Without it SupportsCertificate checks the
	// algorithms only, and allocates less.
	h := *hello
	h.ServerName = ""
	for _, certs := range [2][]*tls.Certificate{exact, wild} {
		for _, cert := range certs {
			if h.SupportsCertificate(cert) == nil {
				return cert, nil
			}
		}
	}
	return exact[0], nil // let the handshake report what does not match
}

// GetClientCertificate returns the certificate for a client handshake, for
// tls.Config.GetClientCertificate: the first the server accepts, by signature
// algorithm and certificate authority. If the authorities match none, it
// returns the first usable one, and the server decides.
func (s *Store) GetClientCertificate(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	all := s.w.current.Load().value.all
	for _, cert := range all {
		if req.SupportsCertificate(cert) == nil {
			return cert, nil
		}
	}
	anyCA := *req
	anyCA.AcceptableCAs = nil
	for _, cert := range all {
		if anyCA.SupportsCertificate(cert) == nil {
			return cert, nil
		}
	}
	return &tls.Certificate{}, nil // send no certificate
}

// Certificates describes the loaded certificates, in configuration order.
func (s *Store) Certificates() []Certificate { return s.w.certificates() }

// Reload loads every pair now. On failure the previous set stays in use and
// the error says why.
func (s *Store) Reload() error { return s.w.reload() }

// Run reloads the pairs when their content changes, looking every
// Config.Interval, until ctx ends; it then returns ctx.Err. A set that fails
// to load is reported and the previous one stays in use. Run also repeats the
// expiry warnings. It can be used as a srv.Worker.
func (s *Store) Run(ctx context.Context) error { return s.w.run(ctx) }
