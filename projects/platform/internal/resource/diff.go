package resource

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

const (
	maxDetails = 8
	maxValue   = 40
)

// member marks an entry of a list or a line of a text.
type member struct{}

type difference struct {
	path []string
	text string
}

// DiffYAML names the values that differ between two YAML documents. Files of a
// cloud-config are known by their path, and JSON inside a string is compared
// by its fields. It returns nothing when only comments or formatting differ.
func DiffYAML(old, next []byte) []string {
	var before, after any
	if yaml.Unmarshal(old, &before) != nil || yaml.Unmarshal(next, &after) != nil {
		return []string{"content differs"}
	}
	found := compare(nil, tree(before), tree(after))
	skip := commonFile(found)
	result := make([]string, len(found))
	for i, d := range found {
		result[i] = strings.TrimSpace(strings.Join(d.path[skip:], ".") + "  " + d.text)
	}
	if len(result) > maxDetails {
		result = append(result[:maxDetails], fmt.Sprintf("… %d more", len(result)-maxDetails))
	}
	return result
}

// DiffText names the lines that differ between two versions of a file.
func DiffText(old, next []byte) []string {
	found := compare(nil, tree(string(old)+"\n#\n"), tree(string(next)+"\n#\n"))
	result := make([]string, len(found))
	for i, d := range found {
		result[i] = strings.TrimSpace(d.text)
	}
	return limit(result, "only order or empty lines differ")
}

func limit(details []string, none string) []string {
	if len(details) == 0 {
		return []string{none}
	}
	if len(details) > maxDetails {
		return append(details[:maxDetails], fmt.Sprintf("… %d more", len(details)-maxDetails))
	}
	return details
}

// commonFile counts the leading path elements up to the one file that contains
// all differences. The name of the stage already identifies it.
func commonFile(found []difference) int {
	if len(found) == 0 {
		return 0
	}
	skip := 0
	for i, element := range found[0].path {
		if slices.ContainsFunc(found, func(d difference) bool { return i >= len(d.path) || d.path[i] != element }) {
			break
		}
		if strings.HasPrefix(element, "/") && i+1 < len(found[0].path) {
			skip = i + 1
		}
	}
	return skip
}

func compare(path []string, old, next any) []difference {
	at := func(key string) []string { return append(slices.Clone(path), key) }
	before, wasMap := old.(map[string]any)
	after, isMap := next.(map[string]any)
	if !wasMap || !isMap {
		if fmt.Sprint(old) == fmt.Sprint(next) {
			return nil
		}
		return []difference{{path, show(old) + " → " + show(next)}}
	}
	keys := maps.Clone(before)
	maps.Copy(keys, after)
	var result []difference
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		was, had := before[key]
		is, has := after[key]
		switch {
		case had && has:
			result = append(result, compare(at(key), was, is)...)
		case has:
			result = append(result, single(path, key, is, "+"))
		default:
			result = append(result, single(path, key, was, "−"))
		}
	}
	return result
}

func single(path []string, key string, value any, sign string) difference {
	switch value.(type) {
	case member:
		return difference{path, sign + " " + shorten(key)}
	case map[string]any:
		return difference{append(slices.Clone(path), key), map[string]string{"+": "added", "−": "removed"}[sign]}
	default:
		return difference{append(slices.Clone(path), key), sign + " " + show(value)}
	}
}

func show(value any) string {
	if _, nested := value.(map[string]any); nested {
		return "…"
	}
	return shorten(fmt.Sprint(value))
}

func shorten(value string) string {
	value = strings.Join(strings.Fields(value), " ")
	if value == "" {
		return `""`
	}
	if runes := []rune(value); len(runes) > maxValue {
		return string(runes[:maxValue-1]) + "…"
	}
	return value
}

// tree turns lists into maps with stable keys, so an inserted entry does not
// shift the others.
func tree(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, child := range typed {
			result[key] = tree(child)
		}
		return result
	case []any:
		result := map[string]any{}
		for i, child := range typed {
			entry, ok := child.(map[string]any)
			if !ok {
				result[fmt.Sprint(child)] = member{}
				continue
			}
			key := fmt.Sprint(i)
			for _, identity := range []string{"path", "name"} {
				if name, ok := entry[identity].(string); ok {
					key, entry = name, maps.Clone(entry)
					delete(entry, identity)
					break
				}
			}
			node := tree(entry).(map[string]any)
			// The content of a file is the file.
			if content, ok := node["content"].(map[string]any); ok {
				delete(node, "content")
				maps.Copy(node, content)
			}
			result[key] = node
		}
		return result
	case string:
		var document map[string]any
		if json.Unmarshal([]byte(typed), &document) == nil {
			return tree(document)
		}
		if lines := strings.Split(strings.TrimRight(typed, "\n"), "\n"); len(lines) > 1 {
			result := map[string]any{}
			for _, line := range lines {
				if line = strings.TrimSpace(line); line != "" {
					result[line] = member{}
				}
			}
			return result
		}
		return typed
	default:
		return value
	}
}
