package identity

import (
	"crypto/sha256"
	"fmt"
	"testing"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestCRIBinding(t *testing.T) {
	objects := map[string][]byte{}
	put := func(s string) string {
		key := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(s)))
		objects[key] = []byte(s)
		return key
	}
	read := func(key string) ([]byte, error) { return objects[key], nil }
	config := put("{}")
	manifest := put(fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":%q}}`, config))
	item := fmt.Sprintf(`{"platform":{"architecture":"arm64","os":"linux"},"digest":%q}`, manifest)
	index := put(`{"schemaVersion":2,"manifests":[` + item + `]}`)
	duplicate := put(`{"schemaVersion":2,"manifests":[` + item + "," + item + `]}`)
	for _, root := range []string{manifest, index} {
		if _, err := bind(root, config, "arm64", read); err != nil {
			t.Fatal(err)
		}
	}
	for name, args := range map[string][3]string{"config": {index, put("other"), "arm64"}, "platform": {index, config, "amd64"}, "duplicate": {duplicate, config, "arm64"}} {
		if _, err := bind(args[0], args[1], args[2], read); err == nil {
			t.Fatal("unbound identity", name)
		}
	}
	objects[manifest] = []byte("tampered")
	if _, err := bind(index, config, "arm64", read); err == nil {
		t.Fatal("corrupt content")
	}
	raw := fmt.Sprintf(`{"Version":"v1","Metadata":{"ID":"abc","Config":{"image":{"image":"docker.io/library/busybox:1.37"}},"ImageRef":%q}}`, config)
	c := &containers.Container{ID: "abc", Image: "docker.io/library/busybox:1.37", Labels: map[string]string{"io.cri-containerd.kind": "container"}, Extensions: map[string]*anypb.Any{extension: {TypeUrl: "github.com/containerd/cri/pkg/store/container/Metadata", Value: []byte(raw)}}}
	if _, got, err := record(c, "abc", index); err != nil || got != config {
		t.Fatal(got, err)
	}
	c.Extensions[extension].Value = []byte(fmt.Sprintf(`{"Version":"v1","Metadata":{"ID":"abc","Config":{"image":{"image":%q,"user_specified_image":"busybox:1.37"}},"ImageRef":%q}}`, config, config))
	if _, got, err := record(c, "abc", index); err != nil || got != config {
		t.Fatal("kubelet identity rejected", got, err)
	}
	c.Extensions[extension].Value = []byte(fmt.Sprintf(`{"Version":"v1","Metadata":{"ID":"abc","Config":{"image":{"image":%q,"user_specified_image":"docker.io/library/busybox@%s"}},"ImageRef":%q}}`, config, index, config))
	if _, _, err := record(c, "abc", index); err != nil {
		t.Fatal("cached tag for requested digest", err)
	}
	if _, _, err := record(c, "abc", manifest); err == nil {
		t.Fatal("accepted different root")
	}
	c.Image = "docker.io/other/busybox:1.37"
	if _, _, err := record(c, "abc", index); err == nil {
		t.Fatal("accepted alias")
	}
}
