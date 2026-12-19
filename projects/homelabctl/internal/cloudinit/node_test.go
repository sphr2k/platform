package cloudinit_test

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sphr2k/platform/projects/homelabctl/internal/cloudinit"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"gopkg.in/yaml.v3"
)

func renderer(t *testing.T) cloudinit.NodeRenderer {
	t.Helper()
	files := fstest.MapFS{
		"node-config/install-mise.sh": &fstest.MapFile{Data: []byte("#!/bin/sh\necho pinned-mise\n")},
		"node-config/cloud-init/base.yaml": &fstest.MapFile{Data: []byte(`#cloud-config
package_update: true
packages: [unattended-upgrades]
write_files:
  - path: /etc/sysctl.d/99-homelab.conf
    content: |
      fs.inotify.max_user_watches = 1048576
      fs.inotify.max_user_instances = 1024
      fs.inotify.max_queued_events = 32768
runcmd:
  - [sysctl, --system]
`)},
		"node-config/cloud-init/hcloud.yaml": &fstest.MapFile{Data: []byte("#cloud-config\nwrite_files:\n  - path: /usr/local/sbin/homelab-hcloud-network\n    content: |\n      ipv6 = \"{{ .Placement.PrimaryIPv6 }}\"\n      args.append(f\"--node-ip={ipv6},{{ .Placement.PrimaryIPv4 }}\")\nruncmd:\n  - [/usr/local/sbin/homelab-hcloud-network]\n")},
		"node-config/cloud-init/esxi.yaml": &fstest.MapFile{Data: []byte(`#cloud-config
packages: [open-vm-tools, thin-provisioning-tools]
write_files:
  - path: /usr/local/sbin/homelab-esxi-node-ip
    content: |
      iface="{{ .Network.Interface }}"
      ipv4="{{ .Network.IPv4.Address }}"
      args.append(f"--node-ip={ipv6},{ipv4}")
  - path: /etc/modules-load.d/homelab-storage.conf
    content: |
      dm_thin_pool
      dm_snapshot
runcmd:
  - [netplan, apply]
  - [/usr/local/sbin/homelab-esxi-node-ip]
`)},
		"node-config/cloud-init/oci.yaml": &fstest.MapFile{Data: []byte(`#cloud-config
write_files:
  - path: /usr/local/sbin/homelab-oci-network
    permissions: "0755"
    content: |
      #!/bin/sh
      curl http://169.254.169.254/opc/v2/instance/id
      # set dhcp6: true and accept-ra: true
      /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
      args="--node-ip=$ipv6,$ipv4 --provider-id=oci://$instance_id"
runcmd:
  - [/usr/local/sbin/homelab-oci-network]
`)},
	}
	return cloudinit.NewNodeRenderer(files)
}

func TestNodeRendererSharesBaselineAndAppliesProviderOverlay(t *testing.T) {
	renderer := renderer(t)
	join := []byte("#cloud-config\nruncmd:\n  - [sh, -c, 'echo fake-join-token']\n")
	baseNode := config.Node{
		Name:   "node-1",
		Auth:   config.Auth{Username: "ubuntu", SSHPublicKey: "ssh-ed25519 AAAAfake"},
		Labels: map[string]string{"homelab.sphr2k.io/location": "cloud"},
	}

	hcloudNode := baseNode
	hcloudNode.Provider = config.ProviderHCloud
	hcloudNode.Placement.PrimaryIPv4 = "178.104.183.96"
	hcloudNode.Placement.PrimaryIPv6 = "2a01:4f8:c015:a61e::1"
	hcloudRendered, err := renderer.Render(hcloudNode, join)
	if err != nil {
		t.Fatalf("Render(hcloud) error = %v", err)
	}

	esxiNode := baseNode
	esxiNode.Name = "node-2"
	esxiNode.Provider = config.ProviderESXi
	esxiNode.Labels = map[string]string{"homelab.sphr2k.io/location": "local"}
	esxiNode.Network = config.Network{
		Interface: "ens192",
		IPv4:      config.IPv4{Address: "10.0.7.21", Gateway: "10.0.7.1", PrefixLength: 24},
		DNS:       []string{"10.0.7.1"},
	}
	esxiRendered, err := renderer.Render(esxiNode, join)
	if err != nil {
		t.Fatalf("Render(esxi) error = %v", err)
	}

	for _, required := range []string{
		"fake-join-token",
		"/etc/sysconfig/kubelet",
		"/etc/default/kubelet",
	} {
		if !strings.Contains(hcloudRendered, required) || !strings.Contains(esxiRendered, required) {
			t.Errorf("shared baseline missing %q", required)
		}
	}
	for rendered, required := range map[string][]string{
		hcloudRendered: {"/etc/sysconfig/kubelet", "--node-labels=homelab.sphr2k.io/location=cloud"},
		esxiRendered:   {"/etc/sysconfig/kubelet", "--node-labels=homelab.sphr2k.io/location=local"},
	} {
		for _, value := range required {
			if !strings.Contains(rendered, value) {
				t.Errorf("node identity missing %q", value)
			}
		}
	}
	for _, rendered := range []string{hcloudRendered, esxiRendered} {
		for _, obsolete := range []string{"homelab-synthetic-ip.service", "/etc/default/homelab-network", "SYNTHETIC_IP="} {
			if strings.Contains(rendered, obsolete) {
				t.Errorf("render still contains obsolete host bootstrap %q", obsolete)
			}
		}
	}
	if !strings.Contains(hcloudRendered, "ipv6 = \"2a01:4f8:c015:a61e::1\"") || !strings.Contains(hcloudRendered, "--node-ip={ipv6},178.104.183.96") {
		t.Error("HCloud render does not persist dual-stack kubelet node IPs")
	}
	if strings.Contains(hcloudRendered, "open-vm-tools") {
		t.Fatal("HCloud render contains ESXi package")
	}
	for _, required := range []string{"open-vm-tools", "ens192", "10.0.7.21/24", "dm_thin_pool", "dm_snapshot", "ipv4=\"10.0.7.21\"", "--node-ip={ipv6},{ipv4}"} {
		if !strings.Contains(esxiRendered, required) {
			t.Errorf("ESXi overlay missing %q", required)
		}
	}
	assertCriticalBootstrapOrder(t, hcloudRendered)
}

func TestNodeRendererAppliesOCIProviderIdentityBeforeJoin(t *testing.T) {
	node := config.Node{
		Name:     "homelab-node-3",
		Provider: config.ProviderOCI,
		Auth:     config.Auth{Username: "ubuntu", SSHPublicKey: "ssh-ed25519 AAAAfake"},
		Labels:   map[string]string{"homelab.sphr2k.io/provider": "oci", "node.kubernetes.io/instance-type": "VM.Standard.A1.Flex"},
	}
	got, err := renderer(t).Render(node, []byte("#cloud-config\nruncmd:\n  - [sh, -c, 'echo join']\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"169.254.169.254/opc/v2/instance/id", "dhcp6: true", "99-disable-network-config.cfg", "--node-ip=$ipv6,$ipv4", "--provider-id=oci://", "homelab.sphr2k.io/provider=oci", "node.kubernetes.io/instance-type=VM.Standard.A1.Flex", "echo join"} {
		if !strings.Contains(got, want) {
			t.Errorf("OCI render missing %q", want)
		}
	}
	if strings.Index(got, "homelab-oci-provider-id") > strings.Index(got, "echo join") {
		t.Fatal("OCI provider identity runs after the join command")
	}
}

func assertCriticalBootstrapOrder(t *testing.T, rendered string) {
	t.Helper()
	var document struct {
		RunCmd []any `yaml:"runcmd"`
	}
	if err := yaml.Unmarshal([]byte(rendered), &document); err != nil {
		t.Fatalf("decode rendered cloud-init: %v", err)
	}
	commands := make([]string, 0, len(document.RunCmd))
	for _, command := range document.RunCmd {
		switch typed := command.(type) {
		case string:
			commands = append(commands, typed)
		case []any:
			parts := make([]string, 0, len(typed))
			for _, part := range typed {
				parts = append(parts, fmt.Sprint(part))
			}
			commands = append(commands, strings.Join(parts, " "))
		}
	}
	joined := strings.Join(commands, "\n")
	join := strings.Index(joined, "fake-join-token")
	if join < 0 {
		t.Fatalf("join command is missing:\n%s", joined)
	}
}

func TestNodeRendererRejectsMissingESXiNetwork(t *testing.T) {
	node := config.Node{Name: "edge", Provider: config.ProviderESXi}
	_, err := renderer(t).Render(node, []byte("#cloud-config\n{}\n"))
	if err == nil || !strings.Contains(err.Error(), "network.interface") {
		t.Fatalf("Render() error = %v, want missing interface", err)
	}
}

func TestOKEUsesSharedSettingsBeforeManagedBootstrap(t *testing.T) {
	files := fstest.MapFS{
		"node-config/cloud-init/base.yaml": {Data: []byte("write_files:\n  - path: /etc/sysctl.d/99-homelab.conf\n    content: inotify settings\nruncmd:\n  - [sysctl, --system]\n")},
		"node-config/cloud-init/oke.yaml":  {Data: []byte("runcmd:\n  - bash /var/run/oke-init.sh --kubelet-extra-args '--hostname-override={{ .Name }}'\n")},
	}
	r := cloudinit.NewNodeRenderer(files)
	out, err := r.RenderOKE(config.Node{Name: "homelab-node-3"})
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := yaml.Unmarshal([]byte(out), &data); err != nil {
		t.Fatal(err)
	}
	commands := data["runcmd"].([]any)
	if len(commands) != 2 || !strings.Contains(fmt.Sprint(commands[0]), "sysctl") || !strings.Contains(fmt.Sprint(commands[1]), "--hostname-override=homelab-node-3") {
		t.Fatalf("managed bootstrap must follow host settings: %v", commands)
	}
	for _, name := range []string{"", "node'; touch /tmp/injected; '", "-invalid", "UPPER"} {
		if _, err := r.RenderOKE(config.Node{Name: name}); err == nil {
			t.Fatalf("accepted unsafe node name %q", name)
		}
	}
}
