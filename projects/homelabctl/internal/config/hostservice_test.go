package config

import (
	"strings"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/hostrecovery"
)

func TestHostServiceConfigurationRejectsUnverifiedRecoveryInputs(t *testing.T) {
	source := `targets:
  homelab:
    hostServices:
      imageguard:
        image: ghcr.io/sphr2k/imageguard-agent@sha256:IMAGE
        artifact: ghcr.io/sphr2k/cli/imageguard@sha256:ARTIFACT
        trust:
          issuer: https://agent.buildkite.com
          identity: https://buildkite.com/sphr2k/homelab-platform-components
        executableSHA256:
          linux/arm64: HASH
`
	source = strings.NewReplacer("IMAGE", strings.Repeat("a", 64), "ARTIFACT", strings.Repeat("b", 64), "HASH", strings.Repeat("c", 64)).Replace(source)
	platform, err := Load(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	request, err := platform.Targets["homelab"].HostServices["imageguard"].RecoveryArtifact(hostrecovery.ImageGuard, "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	if request.Reference == request.TargetReference || request.Binary != "imageguard" {
		t.Fatal("delivery and installation identities were conflated")
	}
	for name, invalid := range map[string]string{
		"mutable image":        strings.Replace(source, "@sha256:"+strings.Repeat("a", 64), ":latest", 1),
		"mutable artifact":     strings.Replace(source, "@sha256:"+strings.Repeat("b", 64), ":latest", 1),
		"unreviewed hash":      strings.Replace(source, strings.Repeat("c", 64), "bad", 1),
		"unsupported platform": strings.Replace(source, "linux/arm64", "darwin/arm64", 1),
		"unsupported product":  strings.Replace(source, "      imageguard:", "      other:", 1),
		"missing publisher":    strings.Replace(source, "https://buildkite.com/sphr2k/homelab-platform-components", "''", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(strings.NewReader(invalid)); err == nil {
				t.Fatal("unsafe recovery configuration accepted")
			}
		})
	}
	if _, err := platform.Targets["homelab"].HostServices["imageguard"].RecoveryArtifact(hostrecovery.ImageGuard, "linux/amd64"); err == nil {
		t.Fatal("missing architecture hash accepted")
	}
}

func TestRetiredImageGuardArchiveInputIsRejected(t *testing.T) {
	_, err := Load(strings.NewReader("targets:\n  homelab:\n    imageguard:\n      artifacts: {}\n"))
	if err == nil || !strings.Contains(err.Error(), "hostServices") {
		t.Fatalf("retired archive input was silently accepted: %v", err)
	}
}
