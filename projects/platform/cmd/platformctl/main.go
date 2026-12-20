// Command platformctl runs the platform CLI.
package main

import (
	"os"

	"github.com/sphr2k/platform/projects/platform/internal/cli/homelab"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	os.Exit(homelab.Main(version, commit, date))
}
