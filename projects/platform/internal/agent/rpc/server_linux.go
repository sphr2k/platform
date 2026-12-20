// Package rpc exposes host observations and audit policy caching to the operator.
package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

type authorized struct{}

func Serve(ctx context.Context, l net.Listener, uid, gid uint32, status protocol.Status, path string, connected func() bool) error {
	defer l.Close()
	if uid == 0 || gid == 0 {
		return errors.New("operator identity must be non-root")
	}
	cached, err := imageguard.Load(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	status.Cached = cached.Revision
	status.Mode = cached.Spec.Mode
	var mu sync.Mutex
	respond := func(w http.ResponseWriter) {
		status.Connected = connected()
		data, _ := os.ReadFile(protocol.LastFailure)
		status.Failure = string(data)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.StatusPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(authorized{}) != true {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		respond(w)
	})
	mux.HandleFunc("PUT "+protocol.PolicyPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(authorized{}) != true {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var s imageguard.Snapshot
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		dec.DisallowUnknownFields()
		if dec.Decode(&s) != nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid snapshot", 400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if err := s.Store(path, status.Cached); err != nil {
			http.Error(w, "snapshot rejected", 422)
			return
		}
		status.Cached = s.Revision
		status.Mode = s.Spec.Mode
		respond(w)
	})
	srv := &http.Server{Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			peer, err := protocol.Peer(c)
			return context.WithValue(ctx, authorized{}, err == nil && peer.Uid == uid && peer.Gid == gid)
		}}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	err = srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
