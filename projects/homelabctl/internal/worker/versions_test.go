package worker

import "testing"

const controlPlaneVersion = "1.37.0"

func TestKubeletSkew(t *testing.T) {
	for _, tc := range []struct {
		worker, api string
		allowed     bool
	}{
		{"1.36.0", controlPlaneVersion, true}, {controlPlaneVersion, controlPlaneVersion, true},
		{"1.38.0", controlPlaneVersion, false}, {"1.33.0", controlPlaneVersion, false},
	} {
		if got := compatibleKubelet(tc.worker, tc.api); got != tc.allowed {
			t.Fatalf("%s against %s: got %v", tc.worker, tc.api, got)
		}
	}
}
