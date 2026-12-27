// Package resource is the contract between the verbs of platformctl and its
// kinds. A kind returns data, plans and steps. It never prints, prompts or
// decides whether a change may run.
package resource

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/pflag"
)

// Kind is one type of object. An empty list of names means all objects.
type Kind interface {
	Info() Info
	// Names lists the declared objects in their natural order.
	Names() ([]string, error)
	Get(ctx context.Context, names []string) ([]Object, error)
	Describe(ctx context.Context, names []string) ([]Object, error)
	// Plan reads and compares. Only the steps of the returned plans change anything.
	Plan(ctx context.Context, names []string) ([]*Plan, error)
	// Export writes the local artifact of the kind and returns its paths.
	Export(ctx context.Context, names []string, to string) ([]string, error)
}

// Info describes a kind to the command line.
type Info struct {
	Name, Plural, Short string
	// Single marks a kind with exactly one object, which takes no name.
	Single bool
	// Columns head the summary of an object. Wide ones follow the others.
	Columns, Wide []string
	// Artifact is what the kind exports. Without one it has no export.
	Artifact, ArtifactShort string
	PlanFlags, ExportFlags  func(*pflag.FlagSet)
}

// Tone tells how a value should be read. The value itself stays unstyled.
type Tone uint8

const (
	Plain Tone = iota
	Good
	Attention
	Bad
	Quiet
)

// Value is one fact.
type Value struct {
	Text string
	Tone Tone
}

func Text(text string) Value { return Value{Text: text} }

func Textf(format string, args ...any) Value { return Value{Text: fmt.Sprintf(format, args...)} }

func (v Value) As(tone Tone) Value { v.Tone = tone; return v }

// Field is a named fact. With From, the value replaces an older one.
type Field struct {
	Name  string
	Value Value
	From  string
}

// Section groups facts below a title.
type Section struct {
	Title  string
	Fields []Field
	// Rows below Columns form a table.
	Columns []string
	Rows    [][]Value
	Notes   []Value
}

// Add appends a fact unless it is empty.
func (s *Section) Add(name string, value Value) {
	if value.Text != "" {
		s.Fields = append(s.Fields, Field{Name: name, Value: value})
	}
}

// Object is one observed object. Its exported fields are the machine-readable result.
type Object interface{ View() View }

// View is what a verb shows of an object.
type View struct {
	Name   string
	Status Value
	Meta   []string
	// Summary has one value for each column of the kind, then the wide ones.
	Summary []Value
	// Problem says why the object could not be read completely.
	Problem  string
	Sections []Section
}

// Plan is the difference between the desired and the observed state of one object.
type Plan struct {
	Name    string   `json:"name"`
	Context []Field  `json:"-"`
	Changes []Change `json:"changes"`
	Risks   []string `json:"risks,omitempty"`
	Notes   []string `json:"notes,omitempty"`
	// Blocked says why the plan must not run.
	Blocked string `json:"blocked,omitempty"`
	// Needs names secret values that the steps write and that are not available.
	Needs []string `json:"needs,omitempty"`
	Steps []Step   `json:"-"`
	// Workspace is a temporary Git checkout with the staged changes for review.
	Workspace string `json:"-"`
	// Result reports what the steps produced.
	Result func() []Field `json:"-"`
	Close  func() error   `json:"-"`
}

// Change is one intended mutation.
type Change struct {
	Target  string   `json:"target"`
	Action  string   `json:"action"`
	Details []string `json:"details,omitempty"`
}

const (
	Create = "create"
	Update = "update"
	Delete = "delete"
	Start  = "start"
	Stop   = "stop"
)

// Step is one unit of work of an apply.
type Step struct {
	Name string
	Run  func(context.Context) error
}

// Change adds a mutation together with the step that performs it.
func (p *Plan) Change(change Change, step string, run func(context.Context) error) {
	p.Changes = append(p.Changes, change)
	p.Steps = append(p.Steps, Step{Name: step, Run: run})
}

// Skipped is returned by a step that did not apply. It does not stop the run.
type Skipped string

func (s Skipped) Error() string { return string(s) }

// Select returns the requested names in their declared order, or all of them.
func Select(info Info, declared, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return declared, nil
	}
	for _, name := range requested {
		if !slices.Contains(declared, name) {
			return nil, &UnknownError{fmt.Sprintf("unknown %s %q, expected one of: %s", info.Name, name, strings.Join(declared, ", "))}
		}
	}
	var result []string
	for _, name := range declared {
		if slices.Contains(requested, name) {
			result = append(result, name)
		}
	}
	return result, nil
}

// UnknownError reports a name that is not declared.
type UnknownError struct{ message string }

func (e *UnknownError) Error() string { return e.message }

// ErrBlocked reports a plan that must not run.
var ErrBlocked = errors.New("the plan cannot be applied")
