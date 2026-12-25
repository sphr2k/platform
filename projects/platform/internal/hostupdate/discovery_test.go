package hostupdate

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDiscoverApprovals(t *testing.T) {
	const repo = "ghcr.io/sphr2k/platform/kairos-k3s-rpi4"
	a, b := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	runs := []buildRun{{10, 2}, {9, 1}, {8, 1}, {7, 1}, {6, 1}}
	tags := map[string]string{repo + ":candidate-10-2": a, repo + ":candidate-9-1": b, repo + ":candidate-8-1": a, repo + ":candidate-7-1": "latest"}
	resolve := func(tag string) (string, error) { return tags[tag], nil }
	calls := 0
	releases := map[string]uint64{repo + "@" + a: 2, repo + "@" + b: 4}
	verify := func(_ context.Context, ref string) (Release, error) {
		calls++
		if releases[ref] == 0 {
			return Release{}, blocked
		}
		return Release{Image: ref, Sequence: releases[ref]}, nil
	}
	pick := func() (Release, error) { return choose(t.Context(), repo, runs, resolve, verify, 1) }
	if got, err := pick(); err != nil || got.Image != repo+"@"+b || calls != 2 {
		t.Fatal(got, err, calls)
	}
	releases[repo+"@"+a] = 4
	if _, err := pick(); !errors.Is(err, blocked) {
		t.Fatal("conflicting sequence accepted")
	}
	delete(releases, repo+"@"+b)
	if got, err := pick(); err != nil || got.Image != repo+"@"+a {
		t.Fatal(got, err)
	}
	delete(releases, repo+"@"+a)
	if _, err := pick(); !errors.Is(err, noApproval) {
		t.Fatal("unsigned candidate accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := choose(ctx, repo, runs, resolve, verify, 1); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := Discover(t.Context(), "unknown"); !errors.Is(err, blocked) {
		t.Fatal(err)
	}
}
