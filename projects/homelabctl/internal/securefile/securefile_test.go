package securefile_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/securefile"
)

func TestWithCreatesProtectedFileAndRemovesDirectory(t *testing.T) {
	var directory string
	err := securefile.With([]byte("secret-join-token"), func(path string) error {
		directory = filepath.Dir(path)
		dirInfo, err := os.Stat(directory)
		if err != nil {
			return err
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("directory mode = %o, want 700", dirInfo.Mode().Perm())
		}
		fileInfo, err := os.Stat(path)
		if err != nil {
			return err
		}
		if fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("file mode = %o, want 600", fileInfo.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(data) != "secret-join-token" {
			t.Fatalf("data = %q", data)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("With() error = %v", err)
	}
	if _, err := os.Stat(directory); !os.IsNotExist(err) {
		t.Fatalf("temporary directory still exists: %v", err)
	}
}

func TestWithRemovesDirectoryAfterCallbackFailure(t *testing.T) {
	var directory string
	want := errors.New("provider failed")
	err := securefile.With([]byte("secret"), func(path string) error {
		directory = filepath.Dir(path)
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("With() error = %v, want %v", err, want)
	}
	if _, err := os.Stat(directory); !os.IsNotExist(err) {
		t.Fatalf("temporary directory still exists: %v", err)
	}
}
