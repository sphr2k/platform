package identity

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPodman(t *testing.T) {
	const imageID = "0123"
	root := t.TempDir()
	write := func(data string, elem ...string) {
		t.Helper()
		path := filepath.Join(append([]string{root}, elem...)...)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(data string) string {
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(data)))
		write(data, "overlay-images", imageID, "="+base64.StdEncoding.EncodeToString([]byte("manifest-"+digest)))
		return digest
	}
	config := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("{}")))
	manifest := fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":%q}}`, config)
	write(manifest, "overlay-images", imageID, "manifest")
	index := stored(fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"platform":{"architecture":%q,"os":"linux"},"digest":%q}]}`, runtime.GOARCH, stored(manifest)))
	foreign := stored(`{"schemaVersion":2,"config":{"digest":"` + index + `"}}`)
	write(fmt.Sprintf(`[{"id":%q,"digest":%q}]`, imageID, index), "overlay-images", "images.json")

	container := func(id, name, image string) string {
		return fmt.Sprintf(`{"id":%q,"image":%q,"metadata":%q}`, id, image, fmt.Sprintf(`{"image-name":%q,"image-id":"0123"}`, name))
	}
	const repo = "ghcr.io/org/app"
	write("["+container("pinned", repo+"@"+index, imageID)+","+container("foreign", repo+"@"+foreign, imageID)+","+
		container("absent", repo+"@"+config, imageID)+","+container("changed", repo+"@"+index, "other")+","+container("rootfs", "", "")+"]", "overlay-containers", "containers.json")
	p := Podman{Root: root}
	if _, err := p.Resolve(t.Context(), "tagged"); err == nil {
		t.Fatal("unknown container accepted")
	}
	write("["+container("tagged", repo+":v1", imageID)+"]", "overlay-containers", "volatile-containers.json")
	for _, id := range []string{"pinned", "tagged"} {
		img, err := p.Resolve(t.Context(), id)
		if err != nil || img.Repository != repo || img.Digest != index || img.ConfigDigest != config {
			t.Fatal(id, img, err)
		}
	}
	for _, id := range []string{"foreign", "absent", "changed", "rootfs"} {
		if _, err := p.Resolve(t.Context(), id); err == nil {
			t.Fatal("accepted", id)
		}
	}
}
