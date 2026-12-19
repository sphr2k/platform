package bootstrap

import (
	"context"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// InteractivePrompter reads the Doppler service token from the terminal with
// echo disabled. The HOMELABCTL_DOPPLER_TOKEN environment variable overrides
// the prompt for non-interactive recovery runs.
type InteractivePrompter struct {
	// Stdin defaults to os.Stdin; overridable for tests.
	Stdin *os.File
}

func (p InteractivePrompter) DopplerServiceToken(_ context.Context) (string, error) {
	if value := strings.TrimSpace(os.Getenv("HOMELABCTL_DOPPLER_TOKEN")); value != "" {
		return value, nil
	}
	stdin := p.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	fd := int(stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", fmt.Errorf("no terminal for doppler token prompt; set HOMELABCTL_DOPPLER_TOKEN")
	}
	fmt.Fprint(os.Stderr, "Doppler service token (dp.st.…): ")
	raw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("token cannot be empty")
	}
	return token, nil
}

// StaticPrompter returns a fixed token; used in tests.
type StaticPrompter struct {
	Token string
	Err   error
}

func (s StaticPrompter) DopplerServiceToken(_ context.Context) (string, error) {
	return s.Token, s.Err
}
