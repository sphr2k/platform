// Package buildinfo reports the identity that release builds link into an executable.
package buildinfo

import (
	"encoding/json"
	"fmt"
	"io"
)

// Print answers --version and --build-info and reports whether args asked for one of them.
func Print(out io.Writer, name, version, sourceRevision string, args []string) bool {
	if len(args) != 1 {
		return false
	}
	switch args[0] {
	case "--version":
		_, _ = fmt.Fprintln(out, name, version)
	case "--build-info":
		_ = json.NewEncoder(out).Encode(map[string]string{
			"name": name, "version": version, "sourceRevision": sourceRevision,
		})
	default:
		return false
	}
	return true
}
