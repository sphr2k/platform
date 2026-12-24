package evidence

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

// Each hook starts a new TUF client. Preserve the signed chain separately:
// updater.New writes its initial root over the mutable root.json on disk.
type rotations struct {
	dir      string
	chain    *trustedmetadata.TrustedMetadata
	upstream fetcher.Fetcher
	offline  bool
}

func (r *rotations) next() string {
	return fmt.Sprintf("%d.root.json", r.chain.Root.Signed.Version+1)
}

func prepareRoots(opts *tuf.Options, offline bool) error {
	chain, err := trustedmetadata.New(opts.Root)
	if err != nil {
		return err
	}
	r := &rotations{dir: filepath.Join(opts.CachePath, "rotations"), chain: chain, upstream: opts.Fetcher, offline: offline}
	for {
		data, err := os.ReadFile(filepath.Join(r.dir, r.next()))
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
		if _, err = chain.UpdateRoot(data); err != nil {
			return fmt.Errorf("verify cached TUF rotation: %w", err)
		}
		opts.WithRoot(data)
	}
	opts.WithFetcher(r)
	return nil
}

func (r *rotations) DownloadFile(url string, limit int64, timeout time.Duration) ([]byte, error) {
	if r.offline {
		return nil, errors.New("TUF refresh required")
	}
	data, err := r.upstream.DownloadFile(url, limit, timeout)
	name := r.next()
	if err != nil || !strings.HasSuffix(url, "/"+name) {
		return data, err
	}
	if _, err = r.chain.UpdateRoot(data); err != nil {
		return nil, err
	}
	if err = os.MkdirAll(r.dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(r.dir, ".root-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err = os.Rename(f.Name(), filepath.Join(r.dir, name)); err != nil {
		return nil, err
	}
	return data, nil
}
