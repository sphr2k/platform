// Command cloudflare-provider builds the Cloudflare provider from pinned upstream source and our overlay.
package main

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed upstream.lock
var upstreamLock string

var lockFormat = regexp.MustCompile(`\Arepository=(https://github\.com/cloudflare/terraform-provider-cloudflare\.git)\ncommit=([a-f0-9]{40})\nversion=(v[0-9]+\.[0-9]+\.[0-9]+)\n\z`)

func main() {
	source := flag.String("source", "", "optional local Git mirror of upstream")
	output := flag.String("output", "", "provider binary path")
	version := flag.String("version", "dev", "version reported by the provider")
	check := flag.Bool("check", false, "apply the overlay to pinned upstream and run its tests")
	flag.Parse()
	if flag.NArg() != 0 || *check == (*output != "") {
		flag.Usage()
		os.Exit(2)
	}
	if err := prepare(*source, *output, *version, *check); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func prepare(source, output, version string, check bool) error {
	lock := lockFormat.FindStringSubmatch(upstreamLock)
	if lock == nil {
		return fmt.Errorf("invalid upstream.lock")
	}
	repository, commit := lock[1], lock[2]
	if source != "" {
		var err error
		if repository, err = filepath.Abs(source); err != nil {
			return err
		}
	}
	root, err := os.MkdirTemp("", "cloudflare-provider-source-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(root) }()

	// Git stays a command, because -source accepts a local mirror. go-git v5.19 runs git-upload-pack
	// for a local path anyway, and it fetches a commit by its ID only from a server that advertises
	// this for protocol v0, which a mirror does not do by default.
	for _, args := range [][]string{
		{"init", "--quiet"},
		{"fetch", "--quiet", "--no-tags", "--depth=1", "--", repository, commit},
		{"checkout", "--quiet", "--detach", commit},
	} {
		if err := run(root, "git", args...); err != nil {
			return err
		}
	}
	head, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil || strings.TrimSpace(string(head)) != commit {
		return fmt.Errorf("upstream checkout does not match %s", commit)
	}
	if err := transform(root); err != nil {
		return err
	}
	if check {
		// The package's own tests need a Cloudflare account.
		if err := run(filepath.Join(root, portalPackage), "go", "test", "-mod=readonly", "-count=1",
			"model.go", "gateway_portal_readback.go", "gateway_portal_readback_test.go"); err != nil {
			return err
		}
		return run(root, "go", "build", "-mod=readonly", "./"+portalPackage, "./"+tokenPackage)
	}
	if output, err = filepath.Abs(output); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	return run(root, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-gcflags=all=-dwarf=false", "-ldflags", "-s -w -X main.version="+version, "-o", output, ".")
}

// run starts git or go. The Go toolchain has no build API: go/build only describes packages, and
// golang.org/x/tools/go/packages runs the go command itself.
func run(dir, tool string, args ...string) error {
	cmd := exec.Command(tool, args...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", tool, args[0], err)
	}
	return nil
}
