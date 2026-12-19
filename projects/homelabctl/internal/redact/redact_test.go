package redact

import (
	"errors"
	"fmt"
	"testing"
)

func TestRedactorReplacesDirectAndWrappedValues(t *testing.T) {
	token := "abcdef0123456789abcdef"
	secret := "0123456789abcdef"
	doppler := "dp.st.super-secret"
	key := "-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----"
	r := New(token, secret, doppler, key)

	wrapped := fmt.Errorf("create: %w", fmt.Errorf("token %s", token))
	got := r.Error(wrapped).Error()
	if r.Contains(got) {
		t.Fatalf("wrapped error still contains secrets: %s", got)
	}
	if got == wrapped.Error() {
		t.Fatal("wrapped error was not redacted")
	}

	stdout := "JOIN_TOKEN=" + token + " DOPPLER=" + doppler
	if r.String(stdout) == stdout {
		t.Fatal("stdout was not redacted")
	}
	if err := r.Scan(stdout, "stderr "+secret, `{"token":"`+token+`"}`); err == nil {
		t.Fatal("Scan must fail when secrets are present")
	}
	if err := r.Scan("provider id 42", "ready"); err != nil {
		t.Fatalf("Scan clean output: %v", err)
	}
}

func TestRedactorIgnoresEmptySecrets(t *testing.T) {
	r := New("", "keep-me")
	if r.String("keep-me") != "[redacted]" {
		t.Fatalf("got %q", r.String("keep-me"))
	}
	if r.Error(errors.New("ok")) == nil {
		t.Fatal("expected non-nil error")
	}
}
