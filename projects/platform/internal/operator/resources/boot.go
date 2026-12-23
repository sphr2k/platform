// Package resources holds volatile operator observations.
package resources

import (
	"github.com/cosi-project/runtime/pkg/resource"
	"github.com/cosi-project/runtime/pkg/resource/meta/spec"
	"github.com/cosi-project/runtime/pkg/resource/typed"
)

const BootType = "BootObservations.platform.sphr2k.io"

type BootSpec struct {
	NodeUID    string
	K3sVersion string
	BootID     string
	Confirmed  bool
}

func (s BootSpec) DeepCopy() BootSpec { return s }

type Boot = typed.Resource[BootSpec, bootExtension]
type bootExtension struct{}

func (bootExtension) ResourceDefinition() spec.ResourceDefinitionSpec {
	return spec.ResourceDefinitionSpec{Type: BootType}
}
func NewBoot(name string) *Boot {
	return typed.NewResource[BootSpec, bootExtension](resource.NewMetadata("operator", BootType, name, resource.VersionUndefined), BootSpec{})
}
