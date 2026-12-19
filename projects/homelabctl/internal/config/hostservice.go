package config

import (
	"fmt"

	"github.com/sphr2k/platform/projects/homelabctl/internal/hostrecovery"
)

// HostService declares reviewed delivery and runtime identities for explicit
// recovery. Merely declaring an artifact never initiates a host operation.
type HostService struct {
	Image            string             `yaml:"image"`
	Artifact         string             `yaml:"artifact"`
	Trust            hostrecovery.Trust `yaml:"trust"`
	ExecutableSHA256 map[string]string  `yaml:"executableSHA256"`
}

func (service HostService) RecoveryArtifact(product hostrecovery.Product, platform string) (hostrecovery.Request, error) {
	binary := ""
	switch product {
	case hostrecovery.ImageGuard:
		binary = "imageguard"
	case hostrecovery.Fabrik:
		binary = "fabrik"
	case hostrecovery.MediaStorage:
		binary = "mediastorage-controller"
	default:
		return hostrecovery.Request{}, fmt.Errorf("unsupported host-service product %q", product)
	}
	request := hostrecovery.Request{Reference: service.Artifact, TargetReference: service.Image, Platform: platform, Binary: binary, ExpectedSHA256: service.ExecutableSHA256[platform], Trust: service.Trust}
	if err := request.Validate(); err != nil {
		return hostrecovery.Request{}, fmt.Errorf("%s %s: %w", product, platform, err)
	}
	return request, nil
}

func validateHostServices(services map[string]HostService) error {
	for product, service := range services {
		if len(service.ExecutableSHA256) == 0 {
			return fmt.Errorf("host service %s requires reviewed per-platform executable hashes", product)
		}
		for platform := range service.ExecutableSHA256 {
			if _, err := service.RecoveryArtifact(hostrecovery.Product(product), platform); err != nil {
				return err
			}
		}
	}
	return nil
}
