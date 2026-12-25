package host

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const mediaRepository = "sphr2k/platform"

// exportMedia downloads the media of a workflow run into a new directory. It
// uses the GitHub CLI, because artifacts need a login even in a public
// repository and gh holds the login of the operator.
func exportMedia(ctx context.Context, name string, node Node, run uint64, seed []byte, to string) (string, error) {
	id := strconv.FormatUint(run, 10)
	raw, err := exec.CommandContext(ctx, "gh", "api", "repos/"+mediaRepository+"/actions/runs/"+id).Output()
	if err != nil {
		return "", fmt.Errorf("read media run %s: %w", id, err)
	}
	var result struct {
		Path, Conclusion, Event string
		Branch                  string `json:"head_branch"`
		Head                    struct {
			Name string `json:"full_name"`
		} `json:"head_repository"`
	}
	if json.Unmarshal(raw, &result) != nil || result.Path != ".github/workflows/kairos-media.yml" || result.Conclusion != "success" || result.Event != "workflow_dispatch" || result.Branch != "main" || result.Head.Name != mediaRepository {
		return "", errors.New("expected a successful run of the Kairos media workflow on main")
	}
	if to == "" {
		to = name + "-media"
	}
	if err := os.Mkdir(to, 0o700); err != nil {
		return "", err
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(to)
		}
	}()
	artifact := "kairos-k3s-" + node.Model
	if err := exec.CommandContext(ctx, "gh", "run", "download", id, "--repo", mediaRepository, "--name", artifact, "--dir", to).Run(); err != nil {
		return "", fmt.Errorf("download %s of run %s: %w", artifact, id, err)
	}
	if err := verifyMedia(to, node); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(to, "10-platform.yaml"), seed, 0o600); err != nil {
		return "", err
	}
	complete = true
	return to, nil
}

func verifyMedia(dir string, n Node) error {
	invalid := errors.New("media does not match the inventory image and checksums")
	image, err := os.ReadFile(filepath.Join(dir, "OCI_IMAGE"))
	if err != nil || strings.TrimSpace(string(image)) != n.Image {
		return invalid
	}
	sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return invalid
	}
	ext := ".iso"
	if n.Model == "rpi4" {
		ext = ".raw"
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	count := 0
	for _, file := range files {
		if !file.Type().IsRegular() {
			return invalid
		}
		if !strings.HasSuffix(file.Name(), ext) {
			continue
		}
		count++
		f, err := os.Open(filepath.Join(dir, file.Name()))
		if err != nil {
			return err
		}
		h := sha256.New()
		size, err := io.Copy(h, f)
		_ = f.Close()
		if err != nil || size == 0 {
			return invalid
		}
		expected := fmt.Sprintf("%x", h.Sum(nil))
		valid := false
		for _, line := range strings.Split(string(sums), "\n") {
			if line == expected+" *"+file.Name() || line == expected+"  "+file.Name() {
				valid = true
			}
		}
		if !valid {
			return invalid
		}
	}
	if count != 1 {
		return invalid
	}
	return nil
}
