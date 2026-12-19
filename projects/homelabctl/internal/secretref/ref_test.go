package secretref

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestResolution(t *testing.T) {
	p := Providers{"test": {"doppler", "example", "dev"}}
	called := 0
	get := func(_ context.Context, v Provider, k string) ([]byte, error) {
		called++
		if v.Project != "example" || k != "KEY" {
			t.Fatal("wrong lookup")
		}
		return nil, errors.New("sensitive")
	}
	for _, r := range []Ref{{"missing", "KEY"}, {"test", "--flag"}} {
		if _, err := p.Resolve(t.Context(), Value{r}, get); err == nil || called != 0 {
			t.Fatal("unexpected lookup")
		}
	}
	if _, err := p.Resolve(t.Context(), Value{Ref{"test", "KEY"}}, get); err == nil || strings.Contains(err.Error(), "sensitive") || called != 1 {
		t.Fatal("unsafe error")
	}
}
