package host

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/secretref"
)

// file is a managed file of a host.
type file struct {
	path string
	mode fs.FileMode
	data []byte
	// secret files are compared on the host and never shown.
	secret bool
	// fixed files contain a secret that is not replaceable.
	fixed   bool
	missing []string
	// seed files belong to another writer once they exist.
	seed bool
}

var (
	placeholder = regexp.MustCompile(`\{\{ ([A-Za-z0-9.-]+) \}\}`)
	safePath    = regexp.MustCompile(`^(/[A-Za-z0-9_@.-]+)+$`)
	packageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)
	safeToken   = regexp.MustCompile("^[!-~]+$")
	secure      = regexp.MustCompile("^K10[[:xdigit:]]{64}::[^[:space:]]+$")
)

const connections = "/etc/NetworkManager/system-connections/"

// directories lists the sources of a host. A later one replaces files of an earlier one.
func (i Inventory) directories(root, id string) []string {
	names := []string{"common", EdgeRole}
	if role := i.host(id).Role; role != EdgeRole {
		names = []string{"common", "node", role, id}
	}
	var result []string
	for _, name := range names {
		result = append(result, filepath.Join(root, "infrastructure", "hosts", name))
	}
	return result
}

// files renders the trees below infrastructure/hosts/*/files for a host. Each
// path in a tree is the path on the host.
func (i Inventory) files(root, id string, lookup secretref.Lookup) ([]file, error) {
	values, err := i.values(root, id)
	if err != nil {
		return nil, err
	}
	secrets := i.secrets(id)
	found := map[string]file{}
	for _, directory := range i.directories(root, id) {
		tree := filepath.Join(directory, "files")
		err := filepath.WalkDir(tree, func(name string, entry fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) && name == tree {
				return nil
			}
			if err != nil || entry.IsDir() {
				return err
			}
			relative, err := filepath.Rel(tree, name)
			if err != nil {
				return err
			}
			path := "/" + filepath.ToSlash(relative)
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() || !safePath.MatchString(path) {
				return fmt.Errorf("%s: expected a regular file with a plain name", name)
			}
			content, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			rendered := file{path: path, mode: 0o644}
			switch {
			case info.Mode()&0o100 != 0:
				rendered.mode = 0o755
			case strings.HasPrefix(path, connections):
				rendered.mode = 0o600
			}
			if err := i.render(&rendered, string(content), values, secrets, lookup); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			found[path] = rendered
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	var result []file
	for _, f := range found {
		result = append(result, f)
	}
	slices.SortFunc(result, func(a, b file) int { return strings.Compare(a.path, b.path) })
	return result, nil
}

func (i Inventory) render(f *file, content string, values map[string]string, secrets map[string]credential, lookup secretref.Lookup) error {
	var problem error
	content = placeholder.ReplaceAllStringFunc(content, func(match string) string {
		name := placeholder.FindStringSubmatch(match)[1]
		if value, ok := values[name]; ok {
			f.seed = f.seed || name == snapshotValue
			return value
		}
		secret, ok := secrets[name]
		if !ok {
			problem = errors.Join(problem, fmt.Errorf("unknown value %s", match))
			return ""
		}
		f.secret, f.fixed, f.mode = true, f.fixed || !replaceable[name], 0o600
		value, err := i.Secrets.Providers.Resolve(secret.reference, lookup)
		var missing secretref.MissingError
		switch {
		case errors.As(err, &missing):
			f.missing = append(f.missing, missing.Key)
		case err != nil:
			problem = errors.Join(problem, err)
		case !secret.valid(string(value)):
			problem = errors.Join(problem, fmt.Errorf("invalid value for %s", match))
		}
		return string(value)
	})
	if problem != nil {
		return problem
	}
	if strings.Contains(content, "{{") {
		return errors.New("malformed placeholder")
	}
	if f.secret || f.seed {
		f.mode = 0o600
	}
	if len(f.missing) == 0 {
		f.data = []byte(content)
	}
	return nil
}

const snapshotValue = "imageguard.snapshot"

// values are the public facts that a file may name.
func (i Inventory) values(root, id string) (map[string]string, error) {
	window, declared := i.Platform.Updates.Window, i.host(id)
	result := map[string]string{
		"host.name":             id,
		"ssh.port":              strconv.Itoa(declared.port),
		"gateway.workerAddress": i.Gateway.Address,
		"updates.timezone":      window.Timezone,
		"updates.start":         window.Start(declared.Role),
	}
	if declared.Role == EdgeRole {
		result["edge.address"], result["edge.peer"] = i.Edge.OCI.Address, i.Edge.OCI.Peer
		return result, nil
	}
	n := i.Hosts.Nodes[id]
	policy, err := loadPolicy(root)
	if err != nil {
		return nil, err
	}
	snapshot, err := compileSeed(policy)
	if err != nil {
		return nil, fmt.Errorf("ImageGuard bootstrap: %w", err)
	}
	maps.Copy(result, map[string]string{
		"host.address":          n.Address,
		"host.labels":           i.registrationLabels(id),
		"host.taints":           list(n.Taints),
		"cluster.apiServerHost": i.Cluster.API,
		"gateway.publicIPv4":    i.Gateway.Public,
		snapshotValue:           string(snapshot),
	})
	if n.OCI == nil {
		maps.Copy(result, map[string]string{
			"host.prefix":  strconv.Itoa(n.Network.Prefix),
			"host.gateway": n.Network.Gateway,
			"host.dns":     n.Network.DNS,
			"host.mac":     strings.ToUpper(n.Network.MAC),
		})
	}
	// Every host may name the ends of all tunnels. An address that is not known yet stops the plan.
	for name, peer := range i.Hosts.Nodes {
		if peer.WireGuard == nil {
			continue
		}
		prefix := "wireguard." + name + "."
		result[prefix+"address"], result[prefix+"nodeAddress"], result[prefix+"publicKey"] = peer.tunnelAddress(), peer.Address, peer.WireGuard.PublicKey
		if peer.OCI != nil && peer.OCI.PublicAddress != "" {
			result[prefix+"publicAddress"] = peer.OCI.PublicAddress
		}
	}
	if i.usesDatastore(id) {
		result["datastore.endpoint"], result["datastore.bucket"] = i.Platform.Datastore.S3.Endpoint, i.Platform.Datastore.S3.Bucket
	}
	return result, nil
}

type credential struct {
	reference secretref.Value
	valid     func(string) bool
}

// replaceable secrets have no counterpart in the cluster or on another host, so apply may replace them.
var replaceable = map[string]bool{"dockerHub.username": true, "dockerHub.token": true}

// secrets are the private values that a file may name. A host knows only its own.
func (i Inventory) secrets(id string) map[string]credential {
	if id == EdgeRole {
		return map[string]credential{"edge.wireguardPrivateKey": {i.Edge.Key, wireguardKey}}
	}
	n := i.Hosts.Nodes[id]
	result := map[string]credential{}
	if k := i.Platform.Kubernetes; n.Role == Server {
		result["k3s.agentToken"] = credential{k.AgentToken, safeToken.MatchString}
		result["k3s.serverToken"] = credential{k.ServerToken, safeToken.MatchString}
		result["k3s.oidcIssuer"] = credential{k.Issuer, validIssuer}
		result["k3s.oidcClientID"] = credential{k.Client, safeToken.MatchString}
	} else {
		// The token of an agent carries the checksum of the cluster CA.
		result["k3s.agentToken"] = credential{n.JoinToken, secure.MatchString}
	}
	if i.usesDatastore(id) {
		d := i.Platform.Datastore
		result["datastore.accessKeyID"] = credential{d.S3.AccessKeyID, safeToken.MatchString}
		result["datastore.secretAccessKey"] = credential{d.S3.SecretAccessKey, safeToken.MatchString}
		result["datastore.peerCertificate"] = credential{d.Peer.Certificate, validCertificate}
		result["datastore.peerKey"] = credential{d.Peer.PrivateKey, validKey}
	}
	if d := i.Platform.DockerHub; d != nil {
		result["dockerHub.username"] = credential{d.Username, safeToken.MatchString}
		result["dockerHub.token"] = credential{d.Token, safeToken.MatchString}
	}
	if n.WireGuard != nil {
		result["host.wireguardPrivateKey"] = credential{n.WireGuard.PrivateKey, wireguardKey}
	}
	if i.Gateway.Worker == id {
		result["gateway.wireguardPrivateKey"] = credential{i.Gateway.Key, wireguardKey}
	}
	return result
}

// usesDatastore is true for a server whose k3s keeps its state in T4.
func (i Inventory) usesDatastore(id string) bool {
	return i.Platform.Datastore != nil && i.Hosts.Nodes[id].Role == Server
}

func validCertificate(text string) bool {
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	_, err := x509.ParseCertificate(block.Bytes)
	return err == nil
}

func validKey(text string) bool {
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "PRIVATE KEY" {
		return false
	}
	_, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	return err == nil
}

func validIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && safeToken.MatchString(issuer)
}

// packages lists what a host needs in addition to the image of openSUSE.
func (i Inventory) packages(root, id string) ([]string, error) {
	var result []string
	for _, directory := range i.directories(root, id) {
		content, err := os.ReadFile(filepath.Join(directory, "packages"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, name := range strings.Fields(string(content)) {
			if !packageName.MatchString(name) {
				return nil, fmt.Errorf("%s: invalid package name %q", directory, name)
			}
			result = append(result, name)
		}
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}
