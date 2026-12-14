package mint

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
)

// BundleConfig configures a [Bundle] of certificate authorities, taken from
// File, Files and Source together.
type BundleConfig struct {
	// File is a PEM file of one or more certificates.
	File string `json:"ca_file" yaml:"ca_file" env:"CA_FILE" usage:"PEM certificate authorities"`
	// Files names further PEM files.
	Files []string `json:"ca_files" yaml:"ca_files" env:"CA_FILES"`
	// Source returns PEM certificates held in memory. It is called at every
	// load, as Config.Source is.
	Source func() ([]byte, error) `json:"-" yaml:"-" env:"-"`
	// SystemRoots adds the bundle to the system's roots instead of replacing
	// them. Use it for clients only: with it, a server would accept client
	// certificates from any public authority.
	SystemRoots bool `json:"system_roots" yaml:"system_roots" env:"SYSTEM_ROOTS"`

	// Interval, ExpiryWarning, OnReload, OnExpiring and Logger are as in
	// Config.
	Interval      time.Duration     `json:"reload_interval" yaml:"reload_interval" env:"RELOAD_INTERVAL" default:"10s"`
	ExpiryWarning time.Duration     `json:"expiry_warning" yaml:"expiry_warning" env:"EXPIRY_WARNING" default:"720h"`
	OnReload      func(error)       `json:"-" yaml:"-" env:"-"`
	OnExpiring    func(Certificate) `json:"-" yaml:"-" env:"-"`
	Logger        *slog.Logger      `json:"-" yaml:"-" env:"-"`
}

// Validate reports settings that cannot work. A zero BundleConfig is valid;
// [NewBundle] rejects it.
func (c BundleConfig) Validate() error {
	var errs []error
	if slices.Contains(c.Files, "") {
		errs = append(errs, errors.New("mint: Files must not contain an empty name"))
	}
	if c.Interval < 0 {
		errs = append(errs, errors.New("mint: Interval must not be negative"))
	}
	return errors.Join(errs...)
}

// Bundle is a reloadable set of certificate authorities. It is safe for
// concurrent use; reading it takes no lock.
type Bundle struct {
	w      watcher[*x509.CertPool]
	system bool
}

// NewBundle loads the authorities of cfg. It fails if any file cannot be
// loaded, or if there are none.
func NewBundle(cfg BundleConfig) (*Bundle, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	paths := slices.Clone(cfg.Files)
	if cfg.File != "" {
		paths = slices.Insert(paths, 0, cfg.File)
	}
	if len(paths) == 0 && cfg.Source == nil {
		return nil, errors.New("mint: no certificate authorities configured")
	}
	source := cfg.Source
	var system *x509.CertPool
	if cfg.SystemRoots {
		var err error
		if system, err = x509.SystemCertPool(); err != nil {
			return nil, fmt.Errorf("mint: system roots: %w", err)
		}
	}

	b := &Bundle{system: cfg.SystemRoots}
	b.w.init(cfg.Interval, cfg.ExpiryWarning, cfg.Logger)
	b.w.onReload, b.w.onExpiring = cfg.OnReload, cfg.OnExpiring
	b.w.read = func() ([][]byte, error) {
		blobs, err := readFiles(paths)
		if err != nil {
			return nil, fmt.Errorf("mint: %w", err)
		}
		if source != nil {
			data, err := source()
			if err != nil {
				return nil, fmt.Errorf("mint: source: %w", err)
			}
			blobs = append(blobs, data)
		}
		return blobs, nil
	}
	b.w.parse = func(blobs [][]byte) (*x509.CertPool, []Certificate, error) {
		pool := x509.NewCertPool()
		if system != nil {
			pool = system.Clone()
		}
		var infos []Certificate
		for i, data := range blobs {
			name := "source[0]"
			if i < len(paths) {
				name = paths[i]
			}
			certs, err := parseBundle(data)
			if err != nil {
				return nil, nil, fmt.Errorf("mint: %s: %w", name, err)
			}
			for _, cert := range certs {
				pool.AddCert(cert)
				infos = append(infos, describe(cert, name))
			}
		}
		return pool, infos, nil
	}
	if err := b.w.reload(); err != nil {
		return nil, err
	}
	return b, nil
}

// Pool returns the current authorities. Do not add to it.
func (b *Bundle) Pool() *x509.CertPool { return b.w.current.Load().value }

// Certificates describes the loaded authorities, not including system roots.
func (b *Bundle) Certificates() []Certificate { return b.w.certificates() }

// Reload loads every authority now. On failure the previous pool stays in use
// and the error says why.
func (b *Bundle) Reload() error { return b.w.reload() }

// Run reloads the authorities when their content changes, as Store.Run does.
func (b *Bundle) Run(ctx context.Context) error { return b.w.run(ctx) }
