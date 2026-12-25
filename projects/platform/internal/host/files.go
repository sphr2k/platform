package host

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

// file is a managed OEM stage.
type file struct {
	name string
	data []byte
}

var filename = regexp.MustCompile("^[0-9]{2}-[a-z0-9-]+[.]yaml$")
var safeToken = regexp.MustCompile("^[!-~]+$")
var secure = regexp.MustCompile("^K10[[:xdigit:]]{64}::[^[:space:]]+$")

// files renders the managed OEM stages of a cluster host.
func (i Inventory) files(root, id string) ([]file, error) {
	role := "worker"
	switch i.Hosts.Nodes[id].Role {
	case "server":
		role = "control-plane"
	case "agent":
	default:
		return nil, bad
	}

	return i.oemFiles(root, id, role)
}
func (i Inventory) oemFiles(root, id, role string) ([]file, error) {
	var result []file
	seen := map[string]bool{}
	for _, dir := range []string{"common", role} {
		path := filepath.Join(root, "infrastructure", "hosts", dir, "oem")
		entries, err := os.ReadDir(path)
		if dir == "common" && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := e.Name()
			if !filename.MatchString(name) || seen[name] || !e.Type().IsRegular() {
				return nil, errors.New("invalid or duplicate managed OEM filename")
			}
			if name == "91-imageguard.yaml" && role == "edge" {
				continue
			}
			if name == "95-wg-ingress.yaml" && i.Gateway.Worker != id {
				continue
			}
			seen[name] = true
			b, err := os.ReadFile(filepath.Join(path, name))
			if err != nil {
				return nil, err
			}
			if !strings.HasPrefix(string(b), "#cloud-config\n") {
				return nil, errors.New("expected Kairos cloud-config")
			}
			if name == "91-imageguard.yaml" {
				b, err = renderSeed(root, b)
				if err != nil {
					return nil, err
				}
			}
			b = []byte(strings.ReplaceAll(string(b), "{{ cluster.apiServerHost }}", i.Cluster.API))
			if name == "90-k3s.yaml" {
				b = []byte(strings.ReplaceAll(string(b), "{{ placement.labels }}", i.registrationLabels(id)))
			}
			if name == "95-wg-ingress.yaml" {
				b = []byte(strings.NewReplacer("{{ gateway.publicIPv4 }}", i.Gateway.Public, "{{ gateway.workerAddress }}", i.Gateway.Address).Replace(string(b)))
			}
			if role == "edge" {
				result = append(result, file{name, b})
				continue
			}
			if strings.Contains(string(b), "{{ cluster.") || strings.Contains(string(b), "{{ gateway.") {
				return nil, bad
			}
			result = append(result, file{name, b})
		}
	}
	if role != "edge" && !seen["90-k3s.yaml"] {
		return nil, errors.New("missing k3s OEM stage")
	}
	slices.SortFunc(result, func(a, b file) int { return strings.Compare(a.name, b.name) })
	return result, nil
}

const privateDir = "/var/lib/rancher/k3s/"

// secret is a private file. Its value is missing when keys are not available.
type secret struct {
	path    string
	value   []byte
	missing []string
}

// private lists the private files of a cluster host.
func (i Inventory) private(n Node, lookup secretref.Lookup) ([]secret, error) {
	resolve := func(target *secret, v secretref.Value) (string, error) {
		value, err := i.Secrets.Providers.Resolve(v, lookup)
		var missing secretref.MissingError
		if errors.As(err, &missing) {
			target.missing = append(target.missing, missing.Key)
			return "", nil
		}
		return string(value), err
	}
	agent, config := secret{path: privateDir + "agent-token"}, secret{path: privateDir + "90-private.yaml"}
	join, err := resolve(&agent, n.K3s.AgentToken)
	if err != nil {
		return nil, err
	}
	if len(agent.missing) == 0 {
		if !safeToken.MatchString(join) || n.Role == "agent" && !secure.MatchString(join) {
			return nil, errors.New("invalid k3s agent token")
		}
		agent.value = []byte(join)
	}
	settings := map[string]any{"server": "https://" + i.Cluster.API + ":6443"}
	result := []secret{agent}
	if n.Role == "server" {
		server := secret{path: privateDir + "server-token"}
		token, err := resolve(&server, n.K3s.ServerToken)
		if err != nil {
			return nil, err
		}
		if len(server.missing) == 0 {
			if !safeToken.MatchString(token) || token == join {
				return nil, errors.New("expected a server token that differs from the agent token")
			}
			server.value = []byte(token)
		}
		result = []secret{server, agent}
		issuer, err := resolve(&config, n.K3s.Issuer)
		if err != nil {
			return nil, err
		}
		client, err := resolve(&config, n.K3s.Client)
		if err != nil {
			return nil, err
		}
		if len(config.missing) == 0 && !validOIDC(issuer, client) {
			return nil, errors.New("invalid OIDC configuration")
		}
		settings = map[string]any{"kube-apiserver-arg": []string{"oidc-issuer-url=" + issuer, "oidc-client-id=" + client}}
	}
	if len(config.missing) == 0 {
		if config.value, err = json.Marshal(settings); err != nil {
			return nil, err
		}
	}
	return append(result, config), nil
}

func validOIDC(issuer, client string) bool {
	u, err := url.Parse(issuer)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && safeToken.MatchString(issuer) && safeToken.MatchString(client)
}
