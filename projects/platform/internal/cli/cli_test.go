package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/sphr2k/charmcli"
	"github.com/sphr2k/platform/projects/platform/internal/app"
	"github.com/sphr2k/platform/projects/platform/internal/cluster"
	"github.com/sphr2k/platform/projects/platform/internal/host"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
	"github.com/sphr2k/platform/projects/platform/internal/router"
)

type box struct {
	Name string `json:"name"`
}

func (b box) View() resource.View {
	return resource.View{Name: b.Name, Status: resource.Text("Ready").As(resource.Good), Summary: []resource.Value{resource.Text("Ready")},
		Sections: []resource.Section{{Title: "System", Fields: []resource.Field{{Name: "color", Value: resource.Text("red")}}}}}
}

// boxes is a kind whose plan the tests choose.
type boxes struct {
	plan *resource.Plan
	ran  []string
}

func (*boxes) Info() resource.Info {
	return resource.Info{Name: "box", Plural: "boxes", Short: "Boxes", Columns: []string{"STATE"}, Artifact: "label", ArtifactShort: "Write a label"}
}
func (*boxes) Names() ([]string, error) { return []string{"a", "b"}, nil }
func (*boxes) Get(_ context.Context, names []string) ([]resource.Object, error) {
	var result []resource.Object
	for _, name := range names {
		result = append(result, box{name})
	}
	return result, nil
}
func (k *boxes) Describe(ctx context.Context, names []string) ([]resource.Object, error) {
	return k.Get(ctx, names)
}
func (k *boxes) Plan(context.Context, []string) ([]*resource.Plan, error) {
	return []*resource.Plan{k.plan}, nil
}
func (*boxes) Export(_ context.Context, _ []string, to string) ([]string, error) {
	return []string{to}, nil
}

func (k *boxes) step(name string, err error) {
	k.plan.Change(resource.Change{Target: name, Action: resource.Update, Details: []string{"color  red → blue"}}, "Paint "+name, func(context.Context) error {
		k.ran = append(k.ran, name)
		return err
	})
}

func run(t *testing.T, kind resource.Kind, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, err bytes.Buffer
	code = charmcli.New().Run(t.Context(), args, charmcli.Streams{In: strings.NewReader(""), Out: &out, Err: &err}, func(runtime *charmcli.Runtime) *cobra.Command {
		return newRoot(runtime, kind)
	})
	return code, out.String(), err.String()
}

func TestEveryVerbWorksOnEveryKind(t *testing.T) {
	source := &host.Source{}
	root := newRoot(charmcli.NewRuntime(charmcli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}), host.NewKind(source), cluster.NewKind(source), app.NewKind(source), router.NewKind(source))
	for _, kind := range []struct{ name, plural, artifact string }{{"host", "hosts", "media"}, {"cluster", "cluster", "kubeconfig"}, {"app", "apps", "manifests"}, {"router", "router", ""}} {
		for _, verb := range []string{"plan", "apply", "get", "describe"} {
			for _, name := range []string{kind.name, kind.plural} {
				if cmd, rest, err := root.Find([]string{verb, name}); err != nil || len(rest) != 0 || cmd.RunE == nil {
					t.Errorf("missing %s %s", verb, name)
				}
			}
		}
		if kind.artifact == "" {
			continue
		}
		if cmd, rest, err := root.Find([]string{"export", kind.artifact}); err != nil || len(rest) != 0 || cmd.RunE == nil {
			t.Errorf("missing export %s", kind.artifact)
		}
	}
}

func TestApplyNeverChangesAnythingUnasked(t *testing.T) {
	kind := &boxes{plan: &resource.Plan{Name: "a"}}
	kind.step("door", nil)
	code, _, stderr := run(t, kind, "apply", "box", "a")
	if code != 2 || len(kind.ran) != 0 || !strings.Contains(stderr, "red → blue") || !strings.Contains(stderr, "--yes") {
		t.Fatalf("code=%d ran=%v stderr=%s", code, kind.ran, stderr)
	}
}

func TestApplyRunsTheStepsOfThePlan(t *testing.T) {
	kind := &boxes{plan: &resource.Plan{Name: "a"}}
	kind.step("door", nil)
	kind.step("lid", errors.New("no paint"))
	kind.step("floor", nil)
	code, _, stderr := run(t, kind, "apply", "box", "a", "--yes")
	if code != 2 || !slices.Equal(kind.ran, []string{"door", "lid"}) || !strings.Contains(stderr, "no paint") {
		t.Fatalf("code=%d ran=%v stderr=%s", code, kind.ran, stderr)
	}
}

func TestYesDoesNotOverrideAPlanThatMustNotRun(t *testing.T) {
	for name, plan := range map[string]*resource.Plan{"blocked": {Name: "a", Blocked: "wrong box"}, "needs": {Name: "a", Needs: []string{"PAINT"}}} {
		kind := &boxes{plan: plan}
		kind.step("door", nil)
		code, _, stderr := run(t, kind, "apply", "boxes", "--yes")
		if code != 2 || len(kind.ran) != 0 || !strings.Contains(stderr, plan.Blocked) || !strings.Contains(stderr, strings.Join(plan.Needs, "")) {
			t.Fatalf("%s: code=%d ran=%v stderr=%s", name, code, kind.ran, stderr)
		}
	}
}

func TestEmptyPlanSucceedsWithoutAQuestion(t *testing.T) {
	code, stdout, _ := run(t, &boxes{plan: &resource.Plan{Name: "a"}}, "apply", "box", "a")
	if code != 0 || !strings.Contains(stdout, "up to date") {
		t.Fatal(code, stdout)
	}
}

func TestOutput(t *testing.T) {
	kind := &boxes{plan: &resource.Plan{Name: "a"}}
	if _, stdout, _ := run(t, kind, "get", "boxes"); !strings.Contains(stdout, "NAME") || !strings.Contains(stdout, "Ready") {
		t.Fatal(stdout)
	}
	if _, stdout, _ := run(t, kind, "describe", "box", "b"); !strings.Contains(stdout, "▌ b") || !strings.Contains(stdout, "● Ready") || !strings.Contains(stdout, "color") {
		t.Fatal(stdout)
	}
	if _, stdout, _ := run(t, kind, "get", "boxes", "-o", "name"); stdout != "box/a\nbox/b\n" {
		t.Fatal(stdout)
	}
	var one box
	if _, stdout, _ := run(t, kind, "describe", "box", "b", "-o", "json"); json.Unmarshal([]byte(stdout), &one) != nil || one.Name != "b" {
		t.Fatal(stdout)
	}
	if _, stdout, _ := run(t, kind, "get", "boxes", "-o", "yaml"); stdout != "- name: a\n- name: b\n" {
		t.Fatal(stdout)
	}
	if _, stdout, _ := run(t, kind, "export", "label", "--to", "x", "-o", "name"); stdout != "x\n" {
		t.Fatal(stdout)
	}
	if code, _, stderr := run(t, kind, "get", "box", "c"); code != 2 || !strings.Contains(stderr, "a, b") {
		t.Fatal(code, stderr)
	}
}
