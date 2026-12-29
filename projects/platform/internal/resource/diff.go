package resource

import (
	"fmt"
	"slices"
	"strings"
)

const (
	maxDetails = 8
	maxValue   = 40
)

// DiffText names the lines that differ between two versions of a file, in
// alphabetical order. Indentation, order and repetition do not count.
func DiffText(old, next []byte) []string {
	before, after := lines(old), lines(next)
	var result []string
	for _, line := range slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(before), after...)))) {
		switch was, is := slices.Contains(before, line), slices.Contains(after, line); {
		case !was:
			result = append(result, "+ "+shorten(line))
		case !is:
			result = append(result, "− "+shorten(line))
		}
	}
	if len(result) == 0 {
		return []string{"only order or empty lines differ"}
	}
	if len(result) > maxDetails {
		return append(result[:maxDetails], fmt.Sprintf("… %d more", len(result)-maxDetails))
	}
	return result
}

func lines(content []byte) []string {
	var result []string
	for line := range strings.Lines(string(content)) {
		if line = strings.TrimSpace(line); line != "" {
			result = append(result, line)
		}
	}
	return result
}

func shorten(value string) string {
	value = strings.Join(strings.Fields(value), " ")
	if runes := []rune(value); len(runes) > maxValue {
		return string(runes[:maxValue-1]) + "…"
	}
	return value
}
