package resource

import (
	"slices"
	"testing"
)

func TestDiffYAMLNamesTheChangedValue(t *testing.T) {
	stage := func(content string) []byte {
		return []byte("#cloud-config\nstages:\n  boot:\n    - name: Update\n      files:\n        - path: /etc/update.json\n          permissions: 384\n          content: '" + content + "'\n")
	}
	old, next := stage(`{"Window":{"Worker":"16:00"},"Name":"xps"}`), stage(`{"Name":"xps","Window":{"Worker":"04:00"}}`)
	want := []string{"Window.Worker  16:00 → 04:00"}
	if got := DiffYAML(old, next); !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	if got := DiffYAML(old, append([]byte("# comment\n"), old...)); len(got) != 0 {
		t.Fatalf("a comment is no difference: %q", got)
	}
}

func TestDiffYAMLShowsAnEntryOnce(t *testing.T) {
	old := []byte("signers: {b: {ref: main, images: [x]}}\ntext: |\n  one\n  two\n")
	next := []byte("signers: {a: {ref: main, images: [x]}, b: {ref: main, images: [w, x]}}\ntext: |\n  zero\n  one\n  two\n")
	want := []string{"signers.a  added", "signers.b.images  + w", "text  + zero"}
	if got := DiffYAML(old, next); !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestSelectKeepsTheDeclaredOrder(t *testing.T) {
	info, declared := Info{Name: "host"}, []string{"pi", "xps", "ingress"}
	got, err := Select(info, declared, []string{"ingress", "pi"})
	if err != nil || !slices.Equal(got, []string{"pi", "ingress"}) {
		t.Fatal(got, err)
	}
	if _, err := Select(info, declared, []string{"other"}); err == nil {
		t.Fatal("accepted an unknown name")
	}
}
