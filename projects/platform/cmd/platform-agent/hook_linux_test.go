package main

import (
	"strings"
	"testing"
)

func TestHookState(t *testing.T) {
	id := strings.Repeat("a", 64)
	valid := `{"id":"` + id + `","status":"creating"}`
	if got, err := hookID(strings.NewReader(valid)); err != nil || got != id {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", strings.Replace(valid, id, "../bad", 1), strings.Replace(valid, "creating", "running", 1)} {
		if _, err := hookID(strings.NewReader(bad)); err == nil {
			t.Fatal("invalid OCI state accepted")
		}
	}
}
