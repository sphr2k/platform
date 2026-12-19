// Package cluster implements homelabctl cluster bootstrap: seeding an empty
// hosted BYOH cluster up to the point where Argo CD takes ownership.
//
// Only the phase registry lives here for now; the phase implementations are
// added by openspec change unify-bootstrap-tooling section 2.
package cluster

import "fmt"

// Phase is one ordered, idempotent step of cluster bootstrap. Phase names are
// part of the recovery CLI contract (--from-phase/--to-phase) and must stay
// stable.
type Phase string

const (
	PhaseRender        Phase = "render"
	PhaseSeedDoppler   Phase = "seed-doppler"
	PhaseSeedDataplane Phase = "seed-dataplane"
	PhaseInstallArgo   Phase = "install-argo"
	PhaseRootApp       Phase = "root-app"
	PhaseVerify        Phase = "verify"
)

// orderedPhases is the canonical execution order. Recovery ranges are bounds
// checked against this list.
var orderedPhases = []Phase{
	PhaseRender,
	PhaseSeedDoppler,
	PhaseSeedDataplane,
	PhaseInstallArgo,
	PhaseRootApp,
	PhaseVerify,
}

// OrderedPhases returns the canonical bootstrap execution order.
func OrderedPhases() []Phase {
	out := make([]Phase, len(orderedPhases))
	copy(out, orderedPhases)
	return out
}

// ParsePhase validates a phase name.
func ParsePhase(value string) (Phase, error) {
	for _, phase := range orderedPhases {
		if string(phase) == value {
			return phase, nil
		}
	}
	return "", fmt.Errorf("unknown phase %q (valid: %s)", value, PhaseNames())
}

// PhaseNames lists the valid phase names in execution order.
func PhaseNames() string {
	out := ""
	for i, phase := range orderedPhases {
		if i > 0 {
			out += ", "
		}
		out += string(phase)
	}
	return out
}

// PhaseRange validates a from/to phase pair against the canonical order and
// returns the inclusive sub-range to execute. Empty values default to the
// first and last phase respectively.
func PhaseRange(from, to string) ([]Phase, error) {
	fromIndex := 0
	toIndex := len(orderedPhases) - 1
	if from != "" {
		phase, err := ParsePhase(from)
		if err != nil {
			return nil, err
		}
		fromIndex = indexOf(phase)
	}
	if to != "" {
		phase, err := ParsePhase(to)
		if err != nil {
			return nil, err
		}
		toIndex = indexOf(phase)
	}
	if fromIndex > toIndex {
		return nil, fmt.Errorf("--from-phase %q runs after --to-phase %q", orderedPhases[fromIndex], orderedPhases[toIndex])
	}
	out := make([]Phase, 0, toIndex-fromIndex+1)
	return append(out, orderedPhases[fromIndex:toIndex+1]...), nil
}

func indexOf(phase Phase) int {
	for i, candidate := range orderedPhases {
		if candidate == phase {
			return i
		}
	}
	return -1
}
