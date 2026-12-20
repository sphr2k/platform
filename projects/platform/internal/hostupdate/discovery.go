package hostupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type buildRun struct {
	ID      uint64 `json:"id"`
	Attempt uint64 `json:"run_attempt"`
}

var noApproval = errors.New("no verifiable Kairos approval among recent builds")

// Discover uses public build metadata only for discovery. The signed
// approval sequence, not tag order or run number, decides the result.
func Discover(ctx context.Context, model string) (Release, error) {
	workflow, repo := "kairos-k3s.yml", "ghcr.io/sphr2k/platform/kairos-k3s"
	switch model {
	case "rpi4":
		workflow = "kairos-rpi4.yml"
		repo += "-rpi4"
	case "generic":
	default:
		return Release{}, blocked
	}
	return discoverProfile(ctx, workflow, repo, Verify)
}
func discoverProfile(ctx context.Context, workflow, repo string, verify func(context.Context, string) (Release, error)) (Release, error) {
	api := "https://api.github.com/repos/sphr2k/platform/actions/workflows/" + workflow + "/runs?branch=main&status=success&per_page=30"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api, nil)
	if err != nil {
		return Release{}, err
	}
	client := http.Client{Timeout: 20 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		return Release{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Release{}, fmt.Errorf("candidate listing: HTTP %d", response.StatusCode)
	}
	var listing struct {
		Runs []buildRun `json:"workflow_runs"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&listing); err != nil {
		return Release{}, err
	}
	dir, err := os.MkdirTemp("", "kairos-discovery-")
	if err != nil {
		return Release{}, err
	}
	defer os.RemoveAll(dir)
	resolve := func(tag string) (string, error) {
		limited, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(limited, "oras", "resolve", tag)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "DOCKER_CONFIG=" + filepath.Join(dir, "docker")}
		data, err := cmd.Output()
		return strings.TrimSpace(string(data)), err
	}
	return choose(ctx, repo, listing.Runs, resolve, verify)
}

func choose(ctx context.Context, repo string, runs []buildRun, resolve func(string) (string, error), verify func(context.Context, string) (Release, error)) (Release, error) {
	if len(runs) > 30 {
		return Release{}, blocked
	}
	seen := map[string]bool{}
	sequences := map[uint64]string{}
	var best Release
	for _, run := range runs {
		if err := ctx.Err(); err != nil {
			return Release{}, err
		}
		if run.ID == 0 || run.Attempt == 0 {
			continue
		}
		digest, err := resolve(fmt.Sprintf("%s:candidate-%d-%d", repo, run.ID, run.Attempt))
		ref := repo + "@" + digest
		if err != nil || !(image.MatchString(ref) || edgeImage.MatchString(ref)) || seen[ref] {
			continue
		}
		seen[ref] = true
		candidate, err := verify(ctx, ref)
		if err != nil || candidate.Image != ref || candidate.Sequence == 0 {
			continue
		}
		if prior := sequences[candidate.Sequence]; prior != "" && prior != ref {
			return Release{}, blocked
		}
		sequences[candidate.Sequence] = ref
		if candidate.Sequence > best.Sequence {
			best = candidate
		}
	}
	if err := ctx.Err(); err != nil {
		return Release{}, err
	}
	if best.Sequence == 0 {
		return Release{}, noApproval
	}
	return best, nil
}
