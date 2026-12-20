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
	"time"

	"github.com/spf13/cobra"
)

func MediaCommand(load func() (Inventory, error), timeout *time.Duration) *cobra.Command {
	var run uint64
	var output string
	c := &cobra.Command{Use: "media NAME", Short: "Download verified Kairos media and write the public first-boot seed", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if run == 0 {
			return errors.New("supply the reviewed media workflow run with --run")
		}
		inv, err := load()
		if err != nil {
			return err
		}
		n, ok := inv.Hosts.Nodes[args[0]]
		if !ok {
			return errors.New("unknown host")
		}
		seed, err := inv.seed(args[0])
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), *timeout)
		defer cancel()
		id := strconv.FormatUint(run, 10)
		const repo = "sphr2k/platform"
		raw, err := exec.CommandContext(ctx, "gh", "api", "repos/"+repo+"/actions/runs/"+id).Output()
		if err != nil {
			return fmt.Errorf("read media run: %w", err)
		}
		var result struct {
			Path, Conclusion, Event string
			Branch                  string `json:"head_branch"`
			Head                    struct {
				Name string `json:"full_name"`
			} `json:"head_repository"`
		}
		if json.Unmarshal(raw, &result) != nil || result.Path != ".github/workflows/kairos-media.yml" || result.Conclusion != "success" || result.Event != "workflow_dispatch" || result.Branch != "main" || result.Head.Name != repo {
			return errors.New("expected a successful main Kairos media workflow run")
		}
		dir, err := os.MkdirTemp(output, "kairos-"+args[0]+"-")
		if err != nil {
			return err
		}
		complete := false
		defer func() {
			if !complete {
				_ = os.RemoveAll(dir)
			}
		}()
		if err = exec.CommandContext(ctx, "gh", "run", "download", id, "--repo", repo, "--name", "kairos-k3s-"+n.Model, "--dir", dir).Run(); err != nil {
			return fmt.Errorf("download media: %w", err)
		}
		if err = verifyMedia(dir, n); err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(dir, "10-platform.yaml"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(seed)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		complete = true
		fmt.Fprintln(cmd.OutOrStdout(), dir)
		return nil
	}}
	c.Flags().Uint64Var(&run, "run", 0, "Reviewed Kairos media workflow run ID")
	c.Flags().StringVar(&output, "output", ".", "Existing parent directory for a new media directory")
	return c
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
