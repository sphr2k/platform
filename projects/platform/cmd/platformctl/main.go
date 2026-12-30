// Command platformctl runs the platform CLI.
package main

import (
	"os"

	"github.com/sphr2k/platform/projects/platform/internal/buildinfo"
	"github.com/sphr2k/platform/projects/platform/internal/cli"
)

// Set by release builds.
var (
	version        = "dev"
	sourceRevision = "unknown"
	date           = "unknown"
)

func main() {
	if buildinfo.Print(os.Stdout, "platformctl", version, sourceRevision, os.Args[1:]) {
		return
	}
	os.Exit(cli.Main(version, sourceRevision, date))
}
