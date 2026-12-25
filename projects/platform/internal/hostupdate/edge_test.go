package hostupdate

import (
	"strings"
	"testing"
)

func TestStandaloneApprovalIsolation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, host := range []profile{edgeHost, podmanHost} {
		ref := host.repo() + "@" + digest
		build := Evidence{ref, workflowRoot + "release.yml", host.revisions[0], strings.Repeat("b", 40), "12", "2", "https://slsa.dev/provenance/v1"}
		signer := Evidence{ref, workflowRoot + "approve.yml", host.revisions[0], strings.Repeat("c", 40), "15", "1", "https://github.com/sphr2k/ci/blob/main/docs/evidence.md#platform-kairos-approval-v1"}
		p := Approval{host.variant, host.variant, "https://github.com/sphr2k/platform/actions/runs/15", build.Source, "12", "2", 3}
		if _, err := matchApproval(build, signer, p, host); err != nil {
			t.Fatal(err)
		}
		if _, err := matchApproval(build, signer, p, clusterHosts); err == nil {
			t.Fatal(host.variant, "accepted by k3s")
		}
		for _, field := range []*string{&build.Revision, &signer.Revision, &p.Channel, &p.Variant, &p.Source, &p.ApprovalRun} {
			saved := *field
			*field = "other"
			if _, err := matchApproval(build, signer, p, host); err == nil {
				t.Fatal("mismatched evidence", host.variant)
			}
			*field = saved
		}
		for _, other := range []string{"k3s", "edge", "podman"} {
			if other == host.variant {
				continue
			}
			build.Image = "ghcr.io/sphr2k/platform/kairos-" + other + "@" + digest
			signer.Image = build.Image
			if _, err := matchApproval(build, signer, p, host); err == nil {
				t.Fatal(other, "image accepted on", host.variant)
			}
		}
		index := `{"manifests":[{"digest":"` + digest + `","platform":{"os":"linux","architecture":"` + host.arch + `"}}]}`
		if !host.index([]byte(index)) || host.index([]byte(strings.Replace(index, host.arch, "riscv64", 1))) {
			t.Fatal("incorrect platform", host.variant)
		}
	}
}

func TestStandaloneConfig(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	edge := edgeConfig{Name: "ingress", Model: "generic", Architecture: "amd64", Image: edgeHost.repo() + digest, IngressService: "edge-ingress.service", WireguardInterface: "wg-ingress"}
	podman := edgeConfig{Name: "containers", Model: "generic", Architecture: "arm64", Image: podmanHost.repo() + digest}
	if !edge.valid("amd64") || !podman.valid("arm64") {
		t.Fatal("valid configuration rejected")
	}
	if edge.valid("arm64") || podman.valid("amd64") {
		t.Fatal("configuration accepted on another architecture")
	}
	edge.WireguardInterface = ""
	podman.IngressService = "edge-ingress.service"
	if edge.valid("amd64") || podman.valid("arm64") {
		t.Fatal("configuration of another host accepted")
	}
}

func TestEdgeTransition(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	boot := Boot{Active: true, ID: "aaaaaaaa-1111-2222-3333-444444444444", SlotHash: a}
	j := Journal{Installed: Release{Image: edgeHost.repo() + "@sha256:" + a}, SlotHash: a}
	if j.valid() {
		t.Fatal("edge release without an approval sequence")
	}
	j.Installed.Sequence = 1
	target := Release{Image: edgeHost.repo() + "@sha256:" + b, Sequence: 2}
	j, e := j.Begin(target, boot)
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
	j.Pending.Target.Image = podmanHost.repo() + "@sha256:" + b
	if j.valid() {
		t.Fatal("edge journal accepted a Podman host image")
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
		if err := (edgeConfig{}).healthy(run); (err != nil) != (broken == "ssh.service") {
			t.Fatal("Podman host", broken, err)
		}
	}
}
