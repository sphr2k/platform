// Package rpc exposes host observations and audit policy caching to the operator.
package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/sphr2k/platform/projects/platform/internal/imageguard"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/agent/peer"
	"github.com/sphr2k/platform/projects/platform/internal/protocol"
)

type caller struct{}

// ErrInstalled ends Serve so that systemd starts the installed agent.
var ErrInstalled = errors.New("agent update installed, restarting")

// only passes requests of one container on. Each endpoint has a single caller.
func only(want peer.Container, next func(http.ResponseWriter, *http.Request, peer.Caller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Context().Value(caller{}).(peer.Caller)
		if c.Container != want {
			log.Printf("container %s/%s may not call %s", c.Namespace, c.Name, r.URL.Path)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r, c)
	}
}

// Serve answers the containers that identify names. install puts the agent from
// the image of the given container in place and reports whether it differs from
// the running one. configure brings the given files into effect.
func Serve(ctx context.Context, l net.Listener, identify func(net.Conn) (peer.Caller, error), install func(context.Context, string) (bool, error), configure func(context.Context, []protocol.NodeConfigFile) ([]protocol.NodeConfigFailure, error), status protocol.Status, path string, connected func() bool) error {
	defer l.Close()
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
	mux.HandleFunc("GET "+protocol.StatusPath, only(peer.Operator, func(w http.ResponseWriter, _ *http.Request, _ peer.Caller) {
		mu.Lock()
		defer mu.Unlock()
		respond(w)
	}))
	mux.HandleFunc("PUT "+protocol.PolicyPath, only(peer.Operator, func(w http.ResponseWriter, r *http.Request, _ peer.Caller) {
		var s imageguard.Snapshot
		if imageguard.Decode(r.Body, &s) != nil {
			http.Error(w, "invalid snapshot", 400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if err := s.Store(path); err != nil {
			http.Error(w, "snapshot rejected", 422)
			return
		}
		status.Cached = s.Revision
		status.Mode = s.Spec.Mode
		respond(w)
	}))
	var configMu sync.Mutex
	mux.HandleFunc("PUT "+protocol.NodeConfigPath, only(peer.Operator, func(w http.ResponseWriter, r *http.Request, _ peer.Caller) {
		var files []protocol.NodeConfigFile
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&files); err != nil {
			http.Error(w, "invalid files: "+err.Error(), http.StatusBadRequest)
			return
		}
		// A unit restart can take longer than the timeouts of the server.
		conn := http.NewResponseController(w)
		if errors.Join(conn.SetReadDeadline(time.Time{}), conn.SetWriteDeadline(time.Time{})) != nil {
			http.Error(w, "cannot hold connection", http.StatusInternalServerError)
			return
		}
		configMu.Lock()
		failures, err := configure(r.Context(), files)
		configMu.Unlock()
		if err != nil {
			log.Printf("node config: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(failures)
	}))
	var installMu sync.Mutex
	installed := make(chan struct{}, 1)
	mux.HandleFunc("POST "+protocol.InstallPath, only(peer.Installer, func(w http.ResponseWriter, r *http.Request, c peer.Caller) {
		// The answer stays open until the agent restarts.
		conn := http.NewResponseController(w)
		if errors.Join(conn.SetReadDeadline(time.Time{}), conn.SetWriteDeadline(time.Time{})) != nil {
			http.Error(w, "cannot hold connection", http.StatusInternalServerError)
			return
		}
		installMu.Lock()
		updated, err := install(r.Context(), c.ID)
		installMu.Unlock()
		if err != nil {
			log.Printf("rejected agent update from container %s: %v", c.ID, err)
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if updated {
			_, _ = io.WriteString(w, "installing\n")
			_ = conn.Flush()
			select {
			case installed <- struct{}{}:
			default:
			}
			return
		}
		_, _ = io.WriteString(w, "current\n")
		_ = conn.Flush()
		<-r.Context().Done()
	}))
	srv := &http.Server{Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			got, err := identify(c)
			if err != nil {
				log.Printf("rejected agent call: %v", err)
			}
			return context.WithValue(ctx, caller{}, got)
		}}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	select {
	case <-installed:
		_ = srv.Close()
		return ErrInstalled
	case err = <-served:
	}
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
