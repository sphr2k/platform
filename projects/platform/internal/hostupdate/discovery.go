package hostupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/evidence"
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

// discoverProfile also reads the former workflow of the images until every host has left it.
func discoverProfile(ctx context.Context, former, repo string, verify func(context.Context, string) (Release, error)) (Release, error) {
	var runs []buildRun
	for _, workflow := range []string{"kairos.yml", former} {
		listed, err := listBuilds(ctx, workflow)
		if err != nil {
			return Release{}, err
		}
		runs = append(runs, listed...)
	}
	resolve := func(tag string) (string, error) {
		limited, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		return evidence.Client{}.Resolve(limited, tag)
	}
	return choose(ctx, repo, runs, resolve, verify)
}

// listBuilds returns nothing for a workflow that does not exist.
func listBuilds(ctx context.Context, workflow string) ([]buildRun, error) {
	api := "https://api.github.com/repos/sphr2k/platform/actions/workflows/" + workflow + "/runs?branch=main&status=success&per_page=30"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Timeout: 20 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("candidate listing: HTTP %d", response.StatusCode)
	}
	var listing struct {
		Runs []buildRun `json:"workflow_runs"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&listing); err != nil {
		return nil, err
	}
	return listing.Runs, nil
}

func choose(ctx context.Context, repo string, runs []buildRun, resolve func(string) (string, error), verify func(context.Context, string) (Release, error)) (Release, error) {
	if len(runs) > 60 {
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
		if err != nil || !(image.MatchString(ref) || standaloneImage.MatchString(ref)) || seen[ref] {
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
