// Command platformctl runs the platform CLI.
package main

import (
	"os"

	"github.com/sphr2k/platform/projects/platform/internal/buildinfo"
	"github.com/sphr2k/platform/projects/platform/internal/cli/homelab"
)

// Set by release builds.
var (
	version        = "dev"
	sourceRevision = "none"
	date           = "unknown"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--build-info" {
		buildinfo.Print(os.Stdout, "platformctl", version, sourceRevision, os.Args[1:])
		return
	}
	os.Exit(homelab.Main(version, sourceRevision, date))
}
