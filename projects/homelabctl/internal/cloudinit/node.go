package cloudinit

import (
	"bytes"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"text/template"

	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"gopkg.in/yaml.v3"
)

const cloudInitWriteFiles = "write_files"

type NodeRenderer struct {
	files fs.FS
}

func NewNodeRenderer(files fs.FS) NodeRenderer {
	return NodeRenderer{files: files}
}

func (r NodeRenderer) Render(node config.Node, join []byte) (string, error) {
	if err := validateRenderNode(node); err != nil {
		return "", err
	}

	layerNames := []string{string(node.Provider)}
	layers := make([]Layer, 0, len(layerNames)+2)
	for _, name := range layerNames {
		layer, err := r.renderTemplate(name, node)
		if err != nil {
			return "", err
		}
		layers = append(layers, layer)
	}

	identity, err := identityLayer(node)
	if err != nil {
		return "", err
	}
	layers = append(layers, Layer{Name: "node", Data: identity})

	joinData, err := decodeYAML(join)
	if err != nil {
		return "", fmt.Errorf("decode join cloud-init: %w", err)
	}
	layers = append(layers, Layer{Name: "join", Data: joinData})
	return Render(layers...)
}

// RenderOKE adds host settings without replacing the managed image's runtime or identity.
func (r NodeRenderer) RenderOKE(node config.Node) (string, error) {
	if node.Name == "" {
		return "", fmt.Errorf("OKE worker name is required")
	}
	if len(node.Name) > 63 || strings.Trim(node.Name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" || strings.HasPrefix(node.Name, "-") || strings.HasSuffix(node.Name, "-") {
		return "", fmt.Errorf("OKE worker name must be a DNS label")
	}
	var layers []Layer
	for _, name := range []string{"base", "oke"} {
		layer, err := r.renderTemplate(name, node)
		if err != nil {
			return "", err
		}
		layers = append(layers, layer)
	}
	return Render(layers...)
}

func (r NodeRenderer) renderTemplate(name string, node config.Node) (Layer, error) {
	path := "node-config/cloud-init/" + name + ".yaml"
	source, err := fs.ReadFile(r.files, path)
	if err != nil {
		return Layer{}, fmt.Errorf("read cloud-init layer %s: %w", name, err)
	}
	tmpl, err := template.New(name).Option("missingkey=error").Parse(string(source))
	if err != nil {
		return Layer{}, fmt.Errorf("parse cloud-init layer %s: %w", name, err)
	}
	var rendered bytes.Buffer
	if err := tmpl.Execute(&rendered, node); err != nil {
		return Layer{}, fmt.Errorf("render cloud-init layer %s: %w", name, err)
	}
	data, err := decodeYAML(rendered.Bytes())
	if err != nil {
		return Layer{}, fmt.Errorf("decode cloud-init layer %s: %w", name, err)
	}
	if name == string(config.ProviderESXi) {
		netplan, err := renderNetplan(node)
		if err != nil {
			return Layer{}, err
		}
		files, _ := data[cloudInitWriteFiles].([]any)
		data[cloudInitWriteFiles] = append(files, cloudInitFile("/etc/netplan/60-homelab-static.yaml", "0600", netplan))
	}
	return Layer{Name: name, Data: data}, nil
}

func renderNetplan(node config.Node) (string, error) {
	network := map[string]any{
		"network": map[string]any{
			"version": 2,
			"ethernets": map[string]any{
				node.Network.Interface: map[string]any{
					"dhcp4":     false,
					"dhcp6":     true,
					"accept-ra": true,
					"addresses": []string{fmt.Sprintf("%s/%d", node.Network.IPv4.Address, node.Network.IPv4.PrefixLength)},
					"routes": []any{map[string]any{
						"to":  "default",
						"via": node.Network.IPv4.Gateway,
					}},
					"nameservers": map[string]any{"addresses": node.Network.DNS},
				},
			},
		},
	}
	data, err := yaml.Marshal(network)
	if err != nil {
		return "", fmt.Errorf("render ESXi netplan: %w", err)
	}
	return string(data), nil
}

func identityLayer(node config.Node) (map[string]any, error) {
	labelKeys := make([]string, 0, len(node.Labels))
	for key := range node.Labels {
		labelKeys = append(labelKeys, key)
	}
	sort.Strings(labelKeys)
	labels := make([]string, 0, len(labelKeys))
	for _, key := range labelKeys {
		labels = append(labels, key+"="+node.Labels[key])
	}
	kubeletArgs := []string{}
	if len(labels) > 0 {
		kubeletArgs = append(kubeletArgs, "--node-labels="+strings.Join(labels, ","))
	}
	kubeletEnvironment := "KUBELET_EXTRA_ARGS=\"" + strings.Join(kubeletArgs, " ") + "\"\n"
	return map[string]any{
		"hostname":         node.Name,
		"manage_etc_hosts": true,
		"users": []any{map[string]any{
			"name":                node.Auth.Username,
			"groups":              "adm,sudo",
			"shell":               "/bin/bash",
			"sudo":                "ALL=(ALL) NOPASSWD:ALL",
			"ssh_authorized_keys": []any{node.Auth.SSHPublicKey},
		}},
		cloudInitWriteFiles: []any{
			cloudInitFile("/etc/default/kubelet", "0644", kubeletEnvironment),
			cloudInitFile("/etc/sysconfig/kubelet", "0644", kubeletEnvironment),
		},
	}, nil
}

func decodeYAML(source []byte) (map[string]any, error) {
	text := strings.TrimSpace(string(source))
	text = strings.TrimSpace(strings.TrimPrefix(text, "#cloud-config"))
	if text == "" {
		return map[string]any{}, nil
	}
	var data map[string]any
	if err := yaml.Unmarshal([]byte(text), &data); err != nil {
		return nil, err
	}
	if data == nil {
		data = map[string]any{}
	}
	return data, nil
}

func validateRenderNode(node config.Node) error {
	if node.Name == "" {
		return fmt.Errorf("node name is required")
	}
	if node.Provider == config.ProviderESXi {
		if node.Network.Interface == "" {
			return fmt.Errorf("node %q network.interface is required for ESXi", node.Name)
		}
		if node.Network.IPv4.Address == "" || node.Network.IPv4.Gateway == "" || node.Network.IPv4.PrefixLength == 0 {
			return fmt.Errorf("node %q complete network.ipv4 is required for ESXi", node.Name)
		}
	}
	if node.Auth.Username == "" || node.Auth.SSHPublicKey == "" {
		return fmt.Errorf("node %q auth username and sshPublicKey are required", node.Name)
	}
	return nil
}

func cloudInitFile(path, mode, content string) map[string]any {
	return map[string]any{"path": path, "permissions": mode, "content": content}
}
