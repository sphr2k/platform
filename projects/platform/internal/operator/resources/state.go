package resources

import (
	"github.com/cosi-project/runtime/pkg/state"
	"github.com/cosi-project/runtime/pkg/state/impl/inmem"
)

// NewState creates an in-memory store. It keeps the COSI namespaces apart.
func NewState() state.State {
	return state.WrapCore(inmem.NewState())
}
