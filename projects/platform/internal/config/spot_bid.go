package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var bidPriceLine = regexp.MustCompile(`^(\s*bidPrice:\s*)("[^"]*"|'[^']*'|[^#\s]+)(\s*(?:#.*)?)$`)

// SetSpotBid updates only the selected Spot node's placement.bidPrice while
// preserving the rest of the YAML file and its formatting.
func SetSpotBid(path, nodeName, expected, next string) error {
	if next == "" {
		return fmt.Errorf("new Spot bid is empty")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve platform file: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat platform file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("platform file %s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read platform file: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse platform file: %w", err)
	}
	resource := findSpotNode(&document, nodeName)
	if resource == nil {
		return fmt.Errorf("Spot node %q not found in platform file", nodeName)
	}
	placement := mappingValue(resource, "placement")
	bid := mappingValue(placement, "bidPrice")
	if bid == nil || bid.Kind != yaml.ScalarNode {
		return fmt.Errorf("Spot node %q has no scalar placement.bidPrice", nodeName)
	}
	if bid.Value != expected {
		return fmt.Errorf("Spot node %q bid changed in platform file: expected %s, found %s", nodeName, expected, bid.Value)
	}
	if bid.Value == next {
		return nil
	}

	lines := strings.SplitAfter(string(data), "\n")
	lineIndex := bid.Line - 1
	if lineIndex < 0 || lineIndex >= len(lines) {
		return fmt.Errorf("locate placement.bidPrice for Spot node %q", nodeName)
	}
	rawLine := lines[lineIndex]
	ending := ""
	if strings.HasSuffix(rawLine, "\n") {
		ending = "\n"
		rawLine = strings.TrimSuffix(rawLine, "\n")
		if strings.HasSuffix(rawLine, "\r") {
			ending = "\r\n"
			rawLine = strings.TrimSuffix(rawLine, "\r")
		}
	}
	line := rawLine
	match := bidPriceLine.FindStringSubmatch(line)
	if match == nil {
		return fmt.Errorf("cannot safely edit placement.bidPrice for Spot node %q", nodeName)
	}
	token := next
	switch {
	case strings.HasPrefix(match[2], "\""):
		token = strconv.Quote(next)
	case strings.HasPrefix(match[2], "'"):
		token = "'" + strings.ReplaceAll(next, "'", "''") + "'"
	}
	lines[lineIndex] = match[1] + token + match[3] + ending
	updated := []byte(strings.Join(lines, ""))

	tmp, err := os.CreateTemp(filepath.Dir(path), ".platform-bid-*")
	if err != nil {
		return fmt.Errorf("create temporary platform file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("preserve platform file permissions: %w", err)
	}
	if _, err := tmp.Write(updated); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write platform file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync platform file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close platform file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace platform file: %w", err)
	}
	return nil
}

func findSpotNode(node *yaml.Node, name string) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.MappingNode && scalarValue(mappingValue(node, "name")) == name && scalarValue(mappingValue(node, "provider")) == "spot" {
		return node
	}
	for _, child := range node.Content {
		if found := findSpotNode(child, name); found != nil {
			return found
		}
	}
	return nil
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func scalarValue(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}
