package secretref

import (
	"context"
	"errors"
	"fmt"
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

func TestComputedPreservesOnlyValueNewlines(t *testing.T) {
	for _, value := range []string{"https://issuer.example", "secret\n"} {
		raw := fmt.Sprintf("{\"KEY\":{\"computed\":%q}}\n", value)
		got, err := computed([]byte(raw), "KEY")
		if err != nil || string(got) != value {
			t.Fatal("changed secret bytes")
		}
	}
	for _, raw := range []string{"invalid", `{"OTHER":{"computed":"value"}}`, `{"KEY":{"raw":"value"}}`} {
		if _, err := computed([]byte(raw), "KEY"); err == nil {
			t.Fatal("accepted missing value")
		}
	}
}
