package securefile

import (
	"fmt"
	"os"
	"path/filepath"
)

// With exposes sensitive data through a short-lived, permission-restricted file.
func With(data []byte, fn func(path string) error) error {
	directory, err := os.MkdirTemp("", "homelab-node-")
	if err != nil {
		return fmt.Errorf("create secure temporary directory: %w", err)
	}
	defer os.RemoveAll(directory)
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("protect temporary directory: %w", err)
	}

	path := filepath.Join(directory, "user-data.yaml")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write secure temporary file: %w", err)
	}
	if err := fn(path); err != nil {
		return err
	}
	return nil
}

// Write writes data to a secure temporary file and returns the path.
// The caller is responsible for cleaning up the parent directory.
func Write(data []byte) (string, error) {
	directory, err := os.MkdirTemp("", "homelab-node-")
	if err != nil {
		return "", fmt.Errorf("create secure temporary directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		os.RemoveAll(directory)
		return "", fmt.Errorf("protect temporary directory: %w", err)
	}

	path := filepath.Join(directory, "user-data.yaml")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		os.RemoveAll(directory)
		return "", fmt.Errorf("write secure temporary file: %w", err)
	}
	return path, nil
}
