package secretref

import (
	"errors"
	"testing"
)

func TestResolveChecksTheReferenceFirst(t *testing.T) {
	p := Providers{"test": {"doppler", "example", "dev"}}
	called := 0
	get := func(key string) (string, bool) { called++; return "value", key == "KEY" }
	for _, r := range []Ref{{"missing", "KEY"}, {"test", "--flag"}} {
		if _, err := p.Resolve(Value{r}, get); err == nil || called != 0 {
			t.Fatal("unexpected lookup")
		}
	}
	if got, err := p.Resolve(Value{Ref{"test", "KEY"}}, get); err != nil || string(got) != "value" {
		t.Fatal(got, err)
	}
	var missing MissingError
	if _, err := p.Resolve(Value{Ref{"test", "OTHER"}}, get); !errors.As(err, &missing) || missing.Key != "OTHER" {
		t.Fatal(err)
	}
}
