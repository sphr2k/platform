package domain

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

//go:embed permissions.json
var catalogBytes []byte
var catalogOnce sync.Once
var catalog map[string]map[string][]string
var catalogErr error

func ValidatePermissions(p PermissionSet) error {
	catalogOnce.Do(func() { catalogErr = json.Unmarshal(catalogBytes, &catalog) })
	if catalogErr != nil {
		return catalogErr
	}
	for _, domain := range []struct {
		name   string
		values map[string]string
	}{{"repository", p.Repository}, {"organization", p.Organization}} {
		for name, level := range domain.values {
			allowed, ok := catalog[domain.name][name]
			if !ok {
				return fmt.Errorf("unsupported %s permission %q", domain.name, name)
			}
			valid := false
			for _, v := range allowed {
				if v == level {
					valid = true
				}
			}
			if !valid {
				return fmt.Errorf("invalid permission level %s:%s=%s", domain.name, name, level)
			}
		}
	}
	return nil
}
