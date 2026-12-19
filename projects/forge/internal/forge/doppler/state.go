package doppler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	stateVersion = 1
	maxStateSize = 1 << 20
	lockPoll     = 10 * time.Millisecond
)

type ledger struct {
	Version      int                  `json:"version"`
	Reservations map[string]time.Time `json:"reservations"`
	BlockedUntil time.Time            `json:"blocked_until,omitzero"`
}

func (p *Provider) initialize() error {
	if err := os.MkdirAll(filepath.Dir(p.statePath), 0700); err != nil {
		return ErrState
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	return p.withLedger(ctx, true, func(state *ledger) error {
		return nil
	})
}

func (p *Provider) reserve(ctx context.Context, name string, ttl time.Duration) (time.Time, error) {
	var expires time.Time
	err := p.withLedger(ctx, false, func(state *ledger) error {
		now := p.now().UTC()
		if now.Before(state.BlockedUntil) {
			return rateLimit{state.BlockedUntil.Sub(now)}
		}
		state.BlockedUntil = time.Time{}
		for id, until := range state.Reservations {
			if !until.IsZero() && !now.Before(until) {
				delete(state.Reservations, id)
			}
		}
		if len(state.Reservations) >= p.capacity {
			return ErrCapacity
		}
		expires = now.Add(ttl).Truncate(time.Second)
		state.Reservations[name] = expires.Add(expiryGrace)
		return nil
	})
	return expires, err
}

func (p *Provider) updateReservation(name string, release bool, blockedUntil, holdUntil time.Time) error {
	// A caller disconnect must not prevent persisting a Doppler response that
	// changes the expiry or imposes a workplace-wide cooldown.
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	return p.withLedger(ctx, false, func(state *ledger) error {
		if release {
			delete(state.Reservations, name)
		} else {
			state.Reservations[name] = holdUntil.UTC()
		}
		if blockedUntil.After(state.BlockedUntil) {
			state.BlockedUntil = blockedUntil.UTC()
		}
		return nil
	})
}

func (p *Provider) withLedger(ctx context.Context, initialize bool, update func(*ledger) error) error {
	// Lock the stable sidecar inode. The data file is replaced on each commit.
	lock, err := os.OpenFile(p.statePath+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return ErrState
	}
	defer func() { _ = lock.Close() }()
	for {
		if ctx.Err() != nil {
			return ErrState
		}
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			return ErrState
		}
		timer := time.NewTimer(lockPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErrState
		case <-timer.C:
		}
	}

	// A marker in the stable lockfile distinguishes initial setup from
	// loss of an initialized ledger, including after a process restart.
	var marker [1]byte
	_, err = lock.ReadAt(marker[:], 0)
	if err != nil && err != io.EOF || err == nil && marker[0] != stateVersion {
		return ErrState
	}
	initialized := marker[0] == stateVersion
	if !initialize && !initialized {
		return ErrState
	}

	state, err := readLedger(p.statePath)
	if errors.Is(err, os.ErrNotExist) && !initialized {
		state = ledger{Version: stateVersion, Reservations: make(map[string]time.Time)}
	} else if err != nil {
		return ErrState
	}
	if err := update(&state); err != nil {
		return err
	}
	if err := writeLedger(p.statePath, state); err != nil {
		return err
	}
	if !initialized {
		if _, err := lock.WriteAt([]byte{stateVersion}, 0); err != nil || lock.Sync() != nil {
			return ErrState
		}
	}
	return nil
}

func readLedger(path string) (ledger, error) {
	var state ledger
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, os.ErrNotExist
	}
	if err != nil {
		return state, ErrState
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxStateSize+1))
	if err != nil || len(data) > maxStateSize || json.Unmarshal(data, &state) != nil ||
		state.Version != stateVersion || state.Reservations == nil {
		return state, ErrState
	}
	return state, nil
}

func writeLedger(path string, state ledger) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return ErrState
	}
	defer func() { _ = dir.Close() }()
	// The lock serializes writers, so one staging file also bounds scratch
	// space when a writer is killed before rename.
	stagingPath := path + ".tmp"
	if err := os.Remove(stagingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrState
	}
	f, err := os.OpenFile(stagingPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrState
	}
	defer func() { _ = os.Remove(stagingPath) }()

	writeErr := json.NewEncoder(f).Encode(state)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil || os.Rename(stagingPath, path) != nil || dir.Sync() != nil {
		return ErrState
	}
	return nil
}
