package spot

import (
	"fmt"
	"testing"
)

func TestIsNotFoundMatchesSDKWrappedMessage(t *testing.T) {
	err := fmt.Errorf("vm pool '%s' not found", "83a715bb-eb6d-4757-ad5a-3ca0c3782fff")
	if !isNotFound(err) {
		t.Fatalf("isNotFound(%q) = false", err)
	}
	if isNotFound(fmt.Errorf("create vm pool: timeout")) {
		t.Fatal("isNotFound matched a non-404 error")
	}
}
