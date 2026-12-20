package hostupdate

import (
	"strings"
	"testing"
)

func TestEdgeApprovalIsolation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	ref := edgeRepo + "@" + digest
	build := Evidence{ref, workflowRoot + "release.yml", edgePin, strings.Repeat("b", 40), "12", "2", "https://slsa.dev/provenance/v1"}
	signer := Evidence{ref, workflowRoot + "approve.yml", edgePin, strings.Repeat("c", 40), "15", "1", "https://github.com/sphr2k/ci/blob/main/docs/evidence.md#platform-kairos-approval-v1"}
	p := Approval{"edge", "edge", "https://github.com/sphr2k/platform/actions/runs/15", build.Source, "12", "2", 3}
	if _, err := matchApproval(build, signer, p, true); err != nil {
		t.Fatal(err)
	}
	if _, err := MatchApproval(build, signer, p); err == nil {
		t.Fatal("edge accepted by k3s")
	}
	for _, field := range []*string{&build.Revision, &signer.Revision, &p.Channel, &p.Variant, &p.Source, &p.ApprovalRun} {
		saved := *field
		*field = "other"
		if _, err := matchApproval(build, signer, p, true); err == nil {
			t.Fatal("mismatched edge evidence")
		}
		*field = saved
	}
	build.Image = "ghcr.io/sphr2k/platform/kairos-k3s@" + digest
	signer.Image = build.Image
	if _, err := matchApproval(build, signer, p, true); err == nil {
		t.Fatal("cluster image accepted on edge")
	}
	index := `{"manifests":[{"digest":"` + digest + `","platform":{"os":"linux","architecture":"amd64"}}]}`
	if !edgeIndex([]byte(index)) || edgeIndex([]byte(strings.Replace(index, "amd64", "arm64", 1))) {
		t.Fatal("incorrect edge platform")
	}
}

func TestEdgeMigration(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	boot := Boot{Active: true, ID: "aaaaaaaa-1111-2222-3333-444444444444", SlotHash: a}
	raw := `{"installed":{"digest":"sha256:` + a + `","sequence":8,"slotHash":"` + a + `"},"pending":null}`
	for _, bad := range []string{strings.Replace(raw, "null", "{}", 1), strings.ReplaceAll(raw, a, b)} {
		if _, e := legacyBaseline([]byte(bad), boot); e == nil {
			t.Fatal("unsafe legacy baseline")
		}
	}
	j, e := legacyBaseline([]byte(raw), boot)
	if e != nil {
		t.Fatal(e)
	}
	target := Release{Image: edgeRepo + "@sha256:" + b, Sequence: 1}
	j, e = j.Begin(target, boot)
	if e != nil {
		t.Fatal(e)
	}
	j, e = j.Prepared(boot.ID, b)
	if e != nil {
		t.Fatal(e)
	}
	boot.ID = "bbbbbbbb-1111-2222-3333-444444444444"
	boot.SlotHash = b
	if _, e = j.Confirm("edge", boot); e == nil {
		t.Fatal("unhealthy edge confirmed")
	}
	boot.ServiceReady = true
	if _, e = j.Confirm("edge", boot); e != nil {
		t.Fatal(e)
	}
}

func TestEdgeTimerHandoff(t *testing.T) {
	for _, fail := range []bool{false, true} {
		old, newTimer := true, false
		run := func(tool string, args ...string) ([]byte, error) {
			switch args[0] {
			case "disable":
				if args[2] == oldTimer {
					old = false
				} else {
					newTimer = false
				}
			case "show":
				if args[3] == "ActiveState" {
					return []byte("inactive"), nil
				}
				return []byte("disabled"), nil
			case "enable":
				if args[2] == edgeTimer {
					if old {
						t.Fatal("two reboot authorities")
					}
					if fail {
						return nil, blocked
					}
					newTimer = true
				} else {
					old = true
				}
			}
			return nil, nil
		}
		if e := transferTimer(run); (e != nil) != fail || old != fail || newTimer == fail {
			t.Fatal("unexpected timer ownership", e)
		}
	}
}

func TestEdgeHealthUsesLocalServicesOnly(t *testing.T) {
	c := edgeConfig{IngressService: "edge-ingress.service", WireguardInterface: "wg-ingress"}
	for _, broken := range []string{"", "ssh.service", "edge-ingress.service", "link", "route"} {
		run := func(tool string, args ...string) ([]byte, error) {
			if broken != "" && strings.Contains(strings.Join(args, " "), broken) {
				return nil, blocked
			}
			switch tool {
			case "systemctl":
				return nil, nil
			case "ip":
				if args[0] == "route" {
					return []byte("connected"), nil
				}
				return []byte(`[{"flags":["UP"],"linkinfo":{"info_kind":"wireguard"}}]`), nil
			default:
				t.Fatal("unexpected external health dependency", tool)
			}
			return nil, blocked
		}
		if err := c.healthy(run); (err != nil) != (broken != "") {
			t.Fatal(broken, err)
		}
	}
}

func TestEdgeLegacyUnitAbsentAfterBoot(t *testing.T) {
	run := func(_ string, args ...string) ([]byte, error) {
		return []byte(map[string]string{"ActiveState": "inactive", "LoadState": "not-found"}[args[3]]), nil
	}
	if !timerOff(run) {
		t.Fatal("old image unit absent")
	}
	restored := false
	err := transferTimer(func(_ string, args ...string) ([]byte, error) {
		if args[0] == "disable" {
			return nil, blocked
		}
		restored = args[0] == "enable" && args[2] == oldTimer
		return nil, nil
	})
	if err == nil || !restored {
		t.Fatal("failed to restore partially disabled timer")
	}
}
