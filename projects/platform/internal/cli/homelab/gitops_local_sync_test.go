package homelab

import "testing"

func TestLocalGitOpsSyncEnabledOnlyOutsideCI(t *testing.T) {
	for _, key := range []string{"CI", "BUILDKITE", "GITHUB_ACTIONS", "GITLAB_CI"} {
		t.Setenv(key, "")
	}
	if !localGitOpsSyncEnabled() {
		t.Fatal("local checkout sync disabled")
	}
	for _, key := range []string{"CI", "BUILDKITE", "GITHUB_ACTIONS", "GITLAB_CI"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "true")
			if localGitOpsSyncEnabled() {
				t.Fatal("CI should not mutate checkout")
			}
		})
	}
}
