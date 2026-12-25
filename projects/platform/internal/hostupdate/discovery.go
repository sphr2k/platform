package hostupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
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
	return discoverModel(ctx, model, 1)
}

// Latest finds the newest approved release for a host with this image. It
// verifies several candidates at once, which a host itself does not do.
func Latest(ctx context.Context, ref, kairosMinor string) (Release, error) {
	const parallel = 8
	if host, ok := standalone(ref); ok {
		config := edgeConfig{Image: ref, KairosMinor: kairosMinor}
		return discoverProfile(ctx, "kairos-edge.yml", host.repo(), config.verify, parallel)
	}
	if strings.Contains(ref, "-rpi4@") {
		return discoverModel(ctx, "rpi4", parallel)
	}
	return discoverModel(ctx, "generic", parallel)
}

func discoverModel(ctx context.Context, model string, parallel int) (Release, error) {
	workflow, repo := "kairos-k3s.yml", "ghcr.io/sphr2k/platform/kairos-k3s"
	switch model {
	case "rpi4":
		workflow = "kairos-rpi4.yml"
		repo += "-rpi4"
	case "generic":
	default:
		return Release{}, blocked
	}
	return discoverProfile(ctx, workflow, repo, Verify, parallel)
}

// discoverProfile also reads the former workflow of the images until every host has left it.
func discoverProfile(ctx context.Context, former, repo string, verify func(context.Context, string) (Release, error), parallel int) (Release, error) {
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
	return choose(ctx, repo, runs, resolve, verify, parallel)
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

func choose(ctx context.Context, repo string, runs []buildRun, resolve func(string) (string, error), verify func(context.Context, string) (Release, error), parallel int) (Release, error) {
	if len(runs) > 60 {
		return Release{}, blocked
	}
	refs := make([]string, len(runs))
	each(len(runs), parallel, func(i int) {
		run := runs[i]
		if ctx.Err() != nil || run.ID == 0 || run.Attempt == 0 {
			return
		}
		digest, err := resolve(fmt.Sprintf("%s:candidate-%d-%d", repo, run.ID, run.Attempt))
		if ref := repo + "@" + digest; err == nil && (image.MatchString(ref) || standaloneImage.MatchString(ref)) {
			refs[i] = ref
		}
	})
	slices.Sort(refs)
	refs = slices.DeleteFunc(slices.Compact(refs), func(ref string) bool { return ref == "" })
	candidates := make([]Release, len(refs))
	each(len(refs), parallel, func(i int) {
		if ctx.Err() != nil {
			return
		}
		candidate, err := verify(ctx, refs[i])
		if err == nil && candidate.Image == refs[i] {
			candidates[i] = candidate
		}
	})
	if err := ctx.Err(); err != nil {
		return Release{}, err
	}
	sequences := map[uint64]string{}
	var best Release
	for _, candidate := range candidates {
		if candidate.Sequence == 0 {
			continue
		}
		if prior := sequences[candidate.Sequence]; prior != "" && prior != candidate.Image {
			return Release{}, blocked
		}
		sequences[candidate.Sequence] = candidate.Image
		if candidate.Sequence > best.Sequence {
			best = candidate
		}
	}
	if best.Sequence == 0 {
		return Release{}, noApproval
	}
	return best, nil
}

// each runs work for 0 to n-1 with a limited number of workers.
func each(n, parallel int, work func(int)) {
	var group sync.WaitGroup
	slots := make(chan struct{}, parallel)
	for i := range n {
		slots <- struct{}{}
		group.Go(func() {
			defer func() { <-slots }()
			work(i)
		})
	}
	group.Wait()
}
