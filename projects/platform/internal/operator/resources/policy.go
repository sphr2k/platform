package resources

import (
	"github.com/cosi-project/runtime/pkg/resource"
	"github.com/cosi-project/runtime/pkg/resource/meta/spec"
	"github.com/cosi-project/runtime/pkg/resource/typed"
)

const PolicyType = "PolicySnapshots.platform.sphr2k.io"

// PolicySpec is volatile. A snapshot never authorizes a maintenance operation.
type PolicySpec struct {
	UID        string
	Generation int64
	Document   string
	Digest     string
	Problem    string
}

func (s PolicySpec) DeepCopy() PolicySpec { return s }

type Policy = typed.Resource[PolicySpec, policyExtension]
type policyExtension struct{}

func (policyExtension) ResourceDefinition() spec.ResourceDefinitionSpec {
	return spec.ResourceDefinitionSpec{Type: PolicyType}
}
func NewPolicy(kind string) *Policy {
	return typed.NewResource[PolicySpec, policyExtension](resource.NewMetadata("operator", PolicyType, kind, resource.VersionUndefined), PolicySpec{})
}
