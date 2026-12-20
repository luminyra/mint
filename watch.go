package mint

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultInterval      = 10 * time.Second
	defaultExpiryWarning = 30 * 24 * time.Hour
	warnAgain            = 24 * time.Hour
)

// snapshot is one successfully loaded set.
type snapshot[T any] struct {
	value T
	certs []Certificate
	built time.Time // when parse ran, for rebuilding once a certificate expires
}

// watcher reads material, parses it, and publishes the result. It keeps the
// last good result when reading or parsing fails.
type watcher[T any] struct {
	read  func() ([][]byte, error)
	parse func([][]byte) (T, []Certificate, error)

	interval   time.Duration
	warning    time.Duration
	onReload   func(error)
	onExpiring func(Certificate)
	logger     *slog.Logger
	now        func() time.Time

	current atomic.Pointer[snapshot[T]]

	mu     sync.Mutex // guards seen, blobs, failed and warned, and serializes loads
	seen   [sha256.Size]byte
	blobs  [][]byte // the material of the current snapshot
	failed string   // the read error of the last attempt, if reading failed
	warned map[[sha256.Size]byte]time.Time
}

func (w *watcher[T]) init(interval, warning time.Duration, logger *slog.Logger) {
	w.interval = interval
	if w.interval == 0 {
		w.interval = defaultInterval
	}
	w.warning = warning
	if w.warning == 0 {
		w.warning = defaultExpiryWarning
	}
	w.logger = logger
	w.now = time.Now
	w.warned = map[[sha256.Size]byte]time.Time{}
}

// load reads and parses the material. Unless force is set, it does nothing
// when the material is what the previous attempt saw, so a failure is reported
// once. changed reports that this call made an attempt.
func (w *watcher[T]) load(force bool) (changed bool, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	blobs, err := w.read()
	if err != nil {
		// A read can also fail while the files are being swapped, as when
		// a link is replaced under an open; try once more before reporting.
		blobs, err = w.read()
	}
	if err != nil {
		changed = force || w.failed != err.Error()
		w.failed = err.Error()
		return changed, err
	}
	sum := checksum(blobs)
	if !force && w.failed == "" && sum == w.seen {
		return false, nil
	}
	w.seen, w.failed = sum, ""
	built := w.now()
	value, certs, err := w.parse(blobs)
	if err != nil {
		// The files are read one at a time, so an update between two reads,
		// such as Kubernetes swapping its ..data link, can pair a new
		// certificate with an old key. Read once more: if the material has
		// changed since, parse that instead of reporting a false failure.
		again, rerr := w.read()
		if rerr != nil {
			return true, err
		}
		if s := checksum(again); s != sum {
			w.seen, blobs, built = s, again, w.now()
			value, certs, err = w.parse(blobs)
		}
		if err != nil {
			return true, err
		}
	}
	w.blobs = blobs
	w.current.Store(&snapshot[T]{value, certs, built})
	return true, nil
}

// rebuild parses the current material again once one of its certificates has
// expired since it was parsed, so that a parse which ranks by expiry, such as
// a Store preferring unexpired certificates, sees the new state although the
// files are unchanged.
func (w *watcher[T]) rebuild(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	snap := w.current.Load()
	if snap == nil || w.blobs == nil {
		return
	}
	expired := false
	for _, c := range snap.certs {
		if c.NotAfter.After(snap.built) && !c.NotAfter.After(now) {
			expired = true
			break
		}
	}
	if !expired {
		return
	}
	if value, certs, err := w.parse(w.blobs); err == nil {
		w.current.Store(&snapshot[T]{value, certs, now})
	}
}

func checksum(blobs [][]byte) (sum [sha256.Size]byte) {
	h := sha256.New()
	var n [8]byte
	for _, b := range blobs {
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	h.Sum(sum[:0])
	return sum
}

func (w *watcher[T]) reload() error {
	_, err := w.load(true)
	if err == nil {
		w.checkExpiry()
	}
	return err
}

func (w *watcher[T]) run(ctx context.Context) error {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if changed, err := w.load(false); changed {
			w.report(ctx, err)
		}
		w.checkExpiry()
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func (w *watcher[T]) report(ctx context.Context, err error) {
	switch {
	case w.onReload != nil:
		w.onReload(err)
	case err != nil:
		w.log().ErrorContext(ctx, "mint: reload failed, keeping the last good certificates", "error", err)
	default:
		w.log().InfoContext(ctx, "mint: certificates reloaded")
	}
}

// checkExpiry rebuilds the snapshot when a certificate has expired since it
// was parsed, and warns about each certificate close to expiry, at most once
// a day.
func (w *watcher[T]) checkExpiry() {
	now := w.now()
	w.rebuild(now)
	if w.warning < 0 {
		return
	}
	var due []Certificate
	w.mu.Lock()
	for id, last := range w.warned { // forget certificates long since replaced
		if now.Sub(last) >= warnAgain {
			delete(w.warned, id)
		}
	}
	for _, c := range w.current.Load().certs {
		if c.NotAfter.Sub(now) > w.warning {
			continue
		}
		if _, ok := w.warned[c.fingerprint]; ok {
			continue
		}
		w.warned[c.fingerprint] = now
		due = append(due, c.clone())
	}
	w.mu.Unlock()
	for _, c := range due {
		if w.onExpiring != nil {
			w.onExpiring(c)
			continue
		}
		w.log().Warn("mint: certificate expires soon", "subject", c.Subject, "names", c.Names,
			"not_after", c.NotAfter, "source", c.Source)
	}
}

func (w *watcher[T]) log() *slog.Logger {
	if w.logger != nil {
		return w.logger
	}
	return slog.Default()
}

func (w *watcher[T]) certificates() []Certificate {
	certs := w.current.Load().certs
	out := make([]Certificate, len(certs))
	for i, c := range certs {
		out[i] = c.clone()
	}
	return out
}

func readFiles(paths []string) ([][]byte, error) {
	blobs := make([][]byte, len(paths))
	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		blobs[i] = data
	}
	return blobs, nil
}
