package hostupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSlotTransition(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	const repo = "ghcr.io/sphr2k/platform/kairos-k3s"
	old := Journal{Installed: Release{Image: repo + "@sha256:" + a, Sequence: 8}, SlotHash: a}
	target := Release{Image: repo + "@sha256:" + b, Sequence: 9}
	before := Boot{ID: "aaaaaaaa-1111-2222-3333-444444444444", Active: true, SlotHash: a}
	for _, bad := range []Release{old.Installed, {Image: target.Image, Sequence: 8}, {Image: repo + "-rpi4@sha256:" + b, Sequence: 9}, {Image: repo + ":latest", Sequence: 9}} {
		if _, err := old.Begin(bad, before); err == nil {
			t.Fatal(bad)
		}
	}
	path := filepath.Join(t.TempDir(), "state")
	persist := func(j Journal) Journal {
		t.Helper()
		if err := j.Save(path); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return loaded
	}
	started, err := old.Begin(target, before)
	if err != nil {
		t.Fatal(err)
	}
	started = persist(started)
	if _, err = started.Begin(target, before); err == nil {
		t.Fatal("overwrote interrupted upgrade")
	}
	after := Boot{ID: "bbbbbbbb-1111-2222-3333-444444444444", Active: true, SlotHash: b, ServiceReady: true, NodeReady: true}
	if _, err = started.Confirm("agent", after); err == nil {
		t.Fatal("unprepared boot")
	}
	ready, err := started.Prepared(before.ID, b)
	if err != nil || started.Pending.SlotHash != "" {
		t.Fatal("prepare", err)
	}
	ready = persist(ready)
	for _, change := range []func(*Boot){func(x *Boot) { x.ID = before.ID }, func(x *Boot) { x.Active = false }, func(x *Boot) { x.SlotHash = a }, func(x *Boot) { x.ServiceReady = false }, func(x *Boot) { x.NodeReady = false }} {
		bad := after
		change(&bad)
		if _, err = ready.Confirm("agent", bad); err == nil {
			t.Fatal(bad)
		}
	}
	for _, role := range []string{"unknown", "server"} {
		if _, err = ready.Confirm(role, after); err == nil {
			t.Fatal(role)
		}
	}
	for _, role := range []string{"agent", "server"} {
		after.APIReady = role == "server"
		done, err := ready.Confirm(role, after)
		if err != nil || persist(done).Installed != target || done.Pending != nil || done.SlotHash != b {
			t.Fatal(role, err)
		}
	}
	if err = os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(path); err == nil {
		t.Fatal("accepted corrupt state")
	}
}
