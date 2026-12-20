package hostupdate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPrepareTransition(t *testing.T) {
	const repo = "ghcr.io/sphr2k/platform/kairos-k3s-rpi4@sha256:"
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	old := Journal{Installed: Release{Image: repo + a, Sequence: 3}, SlotHash: a}
	next := Release{Image: repo + b, Sequence: 4}
	for _, fail := range []string{"", "dry", "begin", "stage", "prepared", "window", "boot"} {
		t.Run("fail-"+fail, func(t *testing.T) {
			state := old
			boot := Boot{ID: "aaaaaaaa-1111-2222-3333-444444444444", SlotHash: a, Active: true}
			stop := errors.New("interrupted")
			boots := 0
			step := transition{
				observe: func() (Boot, error) { return boot, nil },
				eligible: func(target Release) error {
					if target != next {
						t.Fatal("target changed")
					}
					if fail == "window" && boot.SlotHash == b {
						return stop
					}
					return nil
				},
				dryRun: func(_ context.Context, image string) error {
					if image != next.Image {
						t.Fatal(image)
					}
					if fail == "dry" {
						return stop
					}
					return nil
				},
				save: func(j Journal) error {
					if j.Pending == nil {
						t.Fatal("missing intent")
					}
					if fail == "begin" || fail == "prepared" && j.Pending.SlotHash != "" {
						return stop
					}
					state = j
					return nil
				},
				stage: func(_ context.Context, image string) error {
					if image != next.Image || state.Pending == nil || state.Pending.Target != next {
						t.Fatal("stage before journal")
					}
					if fail == "stage" {
						return stop
					}
					boot.SlotHash = b
					if fail == "boot" {
						boot.ID = "bbbbbbbb-1111-2222-3333-444444444444"
					}
					return nil
				},
				reboot: func() error {
					if state.Pending.SlotHash != b {
						t.Fatal("unrecorded slot")
					}
					boots++
					return nil
				},
			}
			err := step.prepare(t.Context(), state, next)
			if fail == "" {
				if err != nil || boots != 1 {
					t.Fatal(err, boots)
				}
			} else if err == nil || boots != 0 {
				t.Fatal("failed attempt rebooted", fail)
			}
			if fail != "dry" && fail != "begin" {
				if state.Pending == nil || step.prepare(t.Context(), state, next) == nil {
					t.Fatal("pending attempt replayed")
				}
			}
		})
	}
}

func TestRestoreProof(t *testing.T) {
	now := time.Now()
	p := restoreProof{Installed: "old", Target: "new", Snapshot: now.Add(-time.Hour), Verified: now, ArchiveSHA256: strings.Repeat("a", 64)}
	if !p.permits(now, "old", "new") || p.permits(now, "other", "new") || p.permits(now, "old", "other") || p.permits(now.Add(24*time.Hour), "old", "new") || p.permits(now.Add(-time.Minute), "old", "new") {
		t.Fatal("restore binding")
	}
}
