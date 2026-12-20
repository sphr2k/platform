// Package buildinfo reports the identity embedded by the Go toolchain.
package buildinfo

import (
	"fmt"
	"io"
	"runtime/debug"
)

func PrintVersion(out io.Writer, name string, args []string) bool {
	if len(args) != 1 || args[0] != "--version" {
		return false
	}
	version := "dev"
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version
		}
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" {
				version = setting.Value
			}
		}
	}
	fmt.Fprintln(out, name, version)
	return true
}
