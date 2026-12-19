package bootstrap

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// CLIDopplerResolver implements DopplerResolver using the Doppler CLI.
type CLIDopplerResolver struct{}

func (CLIDopplerResolver) GetSecret(ctx context.Context, name string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "doppler", "secrets", "get", name, "--plain")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("doppler get %s: %w", name, err)
	}
	value := strings.TrimSpace(string(out))
	if value == "" {
		return "", fmt.Errorf("doppler secret %s is empty or missing", name)
	}
	return value, nil
}

// CLIDopplerValidator validates a service token against a project/config.
type CLIDopplerValidator struct {
	Project string
	Config  string
}

func (v CLIDopplerValidator) Validate(ctx context.Context, token string) error {
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("doppler token is empty")
	}
	project := v.Project
	if project == "" {
		project = "homelab"
	}
	config := v.Config
	if config == "" {
		config = "prd"
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "doppler", "secrets", "--project", project, "--config", config)
	cmd.Env = append(os.Environ(), "DOPPLER_TOKEN="+token)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("doppler token rejected for %s/%s", project, config)
	}
	return nil
}

// FakeDopplerResolver is a test double for DopplerResolver.
type FakeDopplerResolver struct {
	Secrets map[string]string
}

func (f *FakeDopplerResolver) GetSecret(_ context.Context, name string) (string, error) {
	if f.Secrets == nil {
		return "", fmt.Errorf("fake doppler not initialized")
	}
	v, ok := f.Secrets[name]
	if !ok {
		return "", fmt.Errorf("secret %q not in fake", name)
	}
	return v, nil
}
