package resources

import (
	"github.com/cosi-project/runtime/pkg/state"
	"github.com/cosi-project/runtime/pkg/state/impl/inmem"
	"github.com/cosi-project/runtime/pkg/state/impl/namespaced"
)

// NewState creates an isolated in-memory store for each COSI namespace.
func NewState() state.State {
	return state.WrapCore(namespaced.NewState(inmem.Build))
}
