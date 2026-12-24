package guard

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/agent/identity"
)

// Puller fetches an image and identifies the stored copy.
type Puller interface {
	Pull(ctx context.Context, name string) (identity.Image, error)
}

// CheckQuadlets pulls and verifies the images of all .container and .image
// files below dir. It writes one line per problem to out. In audit mode a
// failed verification is not an error.
func (g Guard) CheckQuadlets(ctx context.Context, images Puller, dir string, out io.Writer) error {
	snapshot, err := g.Policy()
	if err != nil {
		return err
	}
	units, err := findUnits(dir)
	if err != nil {
		return err
	}
	failed := 0
	for _, u := range units {
		// The .image file is checked on its own.
		if slices.ContainsFunc(units, func(other unit) bool { return filepath.Base(other.file) == u.image }) {
			continue
		}
		img, err := u.pull(ctx, images)
		tolerated := false
		if err == nil {
			_, err = g.Check(ctx, snapshot, img)
			tolerated = snapshot.Spec.Mode == "audit"
		}
		if err != nil {
			fmt.Fprintf(out, "%s: %s: %s\n", u.file, cmp.Or(u.image, "no image"), reason(err))
			if !tolerated {
				failed++
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d images may not start", failed)
	}
	return nil
}

type unit struct{ file, image string }

func (u unit) pull(ctx context.Context, images Puller) (identity.Image, error) {
	switch filepath.Ext(u.image) {
	case "":
		if u.image == "" {
			return identity.Image{}, errors.New("the file has no Image= line")
		}
	case ".image":
		return identity.Image{}, errors.New("the .image file is missing")
	case ".build":
		return identity.Image{}, errors.New("an image built on the host cannot be checked")
	}
	return images.Pull(ctx, u.image)
}

func findUnits(dir string) ([]unit, error) {
	var units []unit
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		section := ""
		switch filepath.Ext(path) {
		case ".container":
			section = "Container"
		case ".image":
			section = "Image"
		default:
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, err := filepath.Rel(dir, path)
		units = append(units, unit{file, imageKey(string(data), section)})
		return err
	})
	return units, err
}

// imageKey returns the last Image= in the section, which is the one Podman uses.
func imageKey(text, section string) string {
	image, current, pending := "", "", ""
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		line = pending + line
		if rest, ok := strings.CutSuffix(line, "\\"); ok {
			pending = rest + " "
			continue
		}
		pending = ""
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = line[1 : len(line)-1]
		} else if key, value, ok := strings.Cut(line, "="); ok && current == section && strings.TrimSpace(key) == "Image" {
			image = strings.TrimSpace(value)
		}
	}
	return image
}
