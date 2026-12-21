package bootstrap

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Logger receives phase progress messages. Secret material must never be
// passed to it.
type Logger interface {
	Printf(format string, args ...any)
}

// SeedSpec is one ordered unit of the dataplane seed: a rendered file or
// directory (applied recursively, files sorted) relative to the render output.
type SeedSpec struct {
	// Path relative to the render output dir.
	Path string
	// Description for progress output.
	Description string
	// Optional entries are skipped with a log line when missing; required
	// entries fail the phase.
	Optional bool
}

// DataplaneSeed is the ordered bootstrap-critical resource set. It must bring
// up Cilium on an otherwise empty BYOH cluster so the first worker can become
// Ready, plus the CRD/prerequisite chain those
// reference (cert-manager CRDs for the Cilium pki Issuer/Certificate, ESO CRDs
// and stores for the cert-manager cloudflare token).
//
// Everything applied here is also reconciled by Argo CD from the same render;
// applies use the shared argocd-controller field manager so the handoff does
// not move field ownership.
var DataplaneSeed = []SeedSpec{
	{Path: "rendered/platform/00-namespaces", Description: "namespaces"},
	{Path: "rendered/platform/10-cert-manager/customresourcedefinitions.yaml", Description: "cert-manager CRDs"},
	{Path: "rendered/platform/10-external-secrets/customresourcedefinitions.yaml", Description: "external-secrets CRDs"},
	{Path: "rendered/platform/10-external-secrets/clustersecretstores.yaml", Description: "doppler cluster secret store"},
	{Path: "rendered/platform/10-cert-manager/externalsecrets.yaml", Description: "cert-manager prerequisites", Optional: true},
	{Path: "rendered/platform/10-cilium", Description: "cilium"},
	{Path: "rendered/platform/10-coredns", Description: "coredns"},
}

// ApplySeeds applies each seed entry in order and waits for CRDs from that
// entry before applying the next entry so custom resources always follow
// their CRD Established wait.
func ApplySeeds(ctx context.Context, kube Kubectl, renderDir string, seeds []SeedSpec, log Logger) ([]string, error) {
	var crds []string
	for _, seed := range seeds {
		path := filepath.Join(renderDir, seed.Path)
		info, err := os.Stat(path)
		if err != nil {
			if seed.Optional {
				log.Printf("seed %q not rendered, skipping", seed.Description)
				continue
			}
			return nil, fmt.Errorf("seed %q missing at %s: %w", seed.Description, seed.Path, err)
		}

		files, err := manifestFiles(path, info)
		if err != nil {
			return nil, fmt.Errorf("collect seed %q: %w", seed.Description, err)
		}
		if len(files) == 0 {
			if seed.Optional {
				log.Printf("seed %q has no manifests, skipping", seed.Description)
				continue
			}
			return nil, fmt.Errorf("seed %q has no manifests at %s", seed.Description, seed.Path)
		}

		log.Printf("applying %s (%d file(s))", seed.Description, len(files))
		var seedCRDs []string
		for _, file := range files {
			if err := kube.ApplyFile(ctx, file); err != nil {
				return nil, fmt.Errorf("apply %s: %w", seed.Description, err)
			}
			found, err := crdNames(file)
			if err != nil {
				return nil, fmt.Errorf("parse CRDs in %s: %w", filepath.Base(file), err)
			}
			seedCRDs = append(seedCRDs, found...)
		}
		if len(seedCRDs) > 0 {
			if err := WaitForCRDs(ctx, kube, seedCRDs, 2*time.Minute, log); err != nil {
				return nil, err
			}
		}
		crds = append(crds, seedCRDs...)
	}
	return crds, nil
}

// WaitForCRDs waits for every applied CRD to become Established, bounded by
// timeout per CRD.
func WaitForCRDs(ctx context.Context, kube Kubectl, crds []string, timeout time.Duration, log Logger) error {
	for _, name := range dedupe(crds) {
		log.Printf("waiting for crd %s to become Established", name)
		if err := kube.WaitCRDEstablished(ctx, name, timeout); err != nil {
			return fmt.Errorf("crd %s: %w", name, err)
		}
	}
	return nil
}

// manifestFiles returns the sorted YAML files for a seed path. Directories are
// walked recursively so nested component directories are included.
func manifestFiles(path string, info os.FileInfo) ([]string, error) {
	if !info.IsDir() {
		return []string{path}, nil
	}
	var files []string
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// crdNames extracts the names of all CustomResourceDefinition documents in a
// manifest file. Other kinds are ignored.
func crdNames(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var names []string
	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	for {
		var doc struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
		}
		if err := decoder.Decode(&doc); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		if doc.Kind == "CustomResourceDefinition" && doc.Metadata.Name != "" {
			names = append(names, doc.Metadata.Name)
		}
	}
	return names, nil
}

func dedupe(values []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}
