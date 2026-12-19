package cloudinit

import (
	"fmt"
	"reflect"
	"sort"

	"gopkg.in/yaml.v3"
)

type Layer struct {
	Name string
	Data map[string]any
}

func Merge(layers ...Layer) (map[string]any, error) {
	result := make(map[string]any)
	owners := make(map[string]string)
	for _, layer := range layers {
		if layer.Name == "" {
			return nil, fmt.Errorf("cloud-init layer has no name")
		}
		if err := mergeMap(result, layer.Data, "", layer.Name, owners); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func Render(layers ...Layer) (string, error) {
	merged, err := Merge(layers...)
	if err != nil {
		return "", err
	}
	data, err := yaml.Marshal(merged)
	if err != nil {
		return "", fmt.Errorf("marshal cloud-init: %w", err)
	}
	return "#cloud-config\n" + string(data), nil
}

func mergeMap(dst, src map[string]any, prefix, owner string, owners map[string]string) error {
	keys := make([]string, 0, len(src))
	for key := range src {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		incoming := src[key]
		existing, exists := dst[key]
		if !exists {
			dst[key] = clone(incoming)
			owners[path] = owner
			continue
		}

		existingMap, existingIsMap := existing.(map[string]any)
		incomingMap, incomingIsMap := incoming.(map[string]any)
		if existingIsMap && incomingIsMap {
			if err := mergeMap(existingMap, incomingMap, path, owner, owners); err != nil {
				return err
			}
			continue
		}

		existingList, existingIsList := existing.([]any)
		incomingList, incomingIsList := incoming.([]any)
		if existingIsList && incomingIsList {
			if key == "write_files" {
				if err := ensureUniqueWriteFiles(existingList, incomingList, owner, owners[path]); err != nil {
					return err
				}
			}
			dst[key] = append(existingList, cloneSlice(incomingList)...)
			continue
		}

		if reflect.DeepEqual(existing, incoming) {
			continue
		}
		return fmt.Errorf("cloud-init conflict at %s between layers %s and %s", path, owners[path], owner)
	}
	return nil
}

func ensureUniqueWriteFiles(existing, incoming []any, incomingOwner, existingOwner string) error {
	paths := make(map[string]struct{})
	for _, item := range existing {
		if path := writeFilePath(item); path != "" {
			paths[path] = struct{}{}
		}
	}
	for _, item := range incoming {
		path := writeFilePath(item)
		if path == "" {
			continue
		}
		if _, ok := paths[path]; ok {
			return fmt.Errorf("cloud-init write_files conflict at %s between layers %s and %s", path, existingOwner, incomingOwner)
		}
		paths[path] = struct{}{}
	}
	return nil
}

func writeFilePath(value any) string {
	item, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	path, _ := item["path"].(string)
	return path
}

func clone(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, child := range typed {
			result[key] = clone(child)
		}
		return result
	case []any:
		return cloneSlice(typed)
	default:
		return typed
	}
}

func cloneSlice(values []any) []any {
	result := make([]any, len(values))
	for index, value := range values {
		result[index] = clone(value)
	}
	return result
}
