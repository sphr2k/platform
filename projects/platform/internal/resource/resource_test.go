package resource

import (
	"slices"
	"strings"
	"testing"
)

func TestDiffTextNamesTheChangedLines(t *testing.T) {
	old := "a: 1\n\n  b: 2\nc: 3\n"
	for next, want := range map[string][]string{
		"a: 1\n\n  b: 4\nc: 3\n": {"− b: 2", "+ b: 4"},
		"c: 3\na: 1\nb: 2":       {"only order or empty lines differ"},
		"a: 1\nb: 2\nc: 3\n" + strings.Repeat("x", 50) + "\n": {"+ " + strings.Repeat("x", 39) + "…"},
	} {
		if got := DiffText([]byte(old), []byte(next)); !slices.Equal(got, want) {
			t.Errorf("%q: got %q", next, got)
		}
	}
	if got := DiffText(nil, []byte("1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n")); len(got) != maxDetails+1 || got[maxDetails] != "… 2 more" {
		t.Errorf("got %q", got)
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
