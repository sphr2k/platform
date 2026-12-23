package update

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

type FieldKind string

const (
	FieldChartVersion FieldKind = "chartVersion"
	FieldTag          FieldKind = "tag"
	FieldImageRef     FieldKind = "imageRef"
	FieldSourceImage  FieldKind = "sourceImage"
	FieldRef          FieldKind = "ref"
)

type Marker struct {
	SourceID   string
	Name       string
	Category   string
	Datasource string
	Dependency string
	Registry   string
	FieldKind  FieldKind
	Current    string
	File       string
	Line       int
	Quoted     bool
}

var (
	markerPattern   = regexp.MustCompile(`# update:\s*(.*)$`)
	targetPattern   = regexp.MustCompile(`^(\s*)([A-Za-z0-9_.-]+):(\s*)(.+?)(\s*)$`)
	imageTagPattern = regexp.MustCompile(`:([^@\s"']+)(?:@sha256:[a-f0-9]+)?["']?$`)
	semverPattern   = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)
)

func DiscoverMarkers(repoRoot string) ([]Marker, error) {
	var raw []Marker
	collect := func(path string) error {
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.Split(string(content), "\n")
		for index, line := range lines {
			match := markerPattern.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			values, err := markerValues(match[1])
			if err != nil {
				return fmt.Errorf("parse update marker in %s:%d: %w", path, index+1, err)
			}
			if parseBool(values["ignore"]) || values["source"] == "" || values["dep"] == "" || values["name"] == "" {
				continue
			}
			targetLine, targetIndex := nextTargetLine(lines, index)
			if targetIndex < 0 {
				continue
			}
			parts := targetPattern.FindStringSubmatch(targetLine)
			if parts == nil {
				continue
			}
			value, quoted, err := scalarValue(parts[4])
			if err != nil {
				return fmt.Errorf("parse update target in %s:%d: %w", path, targetIndex+1, err)
			}
			kind := detectFieldKind(parts[2], value, values["source"], values["dep"])
			if kind == "" {
				continue
			}
			current := value
			if kind == FieldImageRef || kind == FieldSourceImage {
				imageMatch := imageTagPattern.FindStringSubmatch(value)
				if imageMatch == nil {
					continue
				}
				current = imageMatch[1]
			}
			relative, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			raw = append(raw, Marker{
				Name: values["name"], Category: categoryFor(kind), Datasource: values["source"],
				Dependency: values["dep"], Registry: values["registry"],
				FieldKind: kind, Current: current, File: filepath.ToSlash(relative), Line: targetIndex + 1, Quoted: quoted,
			})
		}
		return nil
	}
	root := filepath.Join(repoRoot, "cluster")
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || (filepath.Ext(path) != ".yaml" && filepath.Ext(path) != ".yml") {
			return nil
		}
		if strings.Contains(path, string(filepath.Separator)+"files"+string(filepath.Separator)) {
			return nil
		}
		found, err := blockMarkers(repoRoot, path)
		if err != nil {
			return err
		}
		raw = append(raw, found...)
		return collect(path)
	})
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err := collect(filepath.Join(repoRoot, "vendir.yml")); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	sort.Slice(raw, func(i, j int) bool {
		left, right := strings.ToLower(raw[i].Name), strings.ToLower(raw[j].Name)
		if left != right {
			return left < right
		}
		return raw[i].File < raw[j].File
	})
	sourceIDs := map[sourceKey]string{}
	for index := range raw {
		fingerprint := sourceFingerprint(raw[index])
		sourceID, ok := sourceIDs[fingerprint]
		if !ok {
			sourceID = fmt.Sprintf("source%03d-%s", len(sourceIDs)+1, slugify(raw[index].Name))
			sourceIDs[fingerprint] = sourceID
		}
		raw[index].SourceID = sourceID
	}
	return raw, nil
}

// blockMarkers finds the versions with a fixed place in cluster/: charts and
// workload images with a plain version tag. Anything else needs a comment.
func blockMarkers(repoRoot, path string) ([]Marker, error) {
	relative, err := filepath.Rel(repoRoot, path)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var markers []Marker
	decoder := yaml.NewDecoder(file)
	for {
		var document struct {
			Kind   string `yaml:"kind"`
			Charts map[string]struct {
				Repo    string    `yaml:"repo"`
				Chart   string    `yaml:"chart"`
				Version yaml.Node `yaml:"version"`
			} `yaml:"charts"`
			Workloads map[string]struct {
				Image yaml.Node `yaml:"image"`
			} `yaml:"workloads"`
		}
		if err := decoder.Decode(&document); err == io.EOF {
			return markers, nil
		} else if err != nil {
			return nil, fmt.Errorf("parse %s: %w", relative, err)
		}
		if document.Kind != "" {
			continue
		}
		add := func(node yaml.Node, marker Marker) {
			marker.File, marker.Line, marker.Category = filepath.ToSlash(relative), node.Line, categoryFor(marker.FieldKind)
			marker.Quoted = node.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0
			markers = append(markers, marker)
		}
		for name, chart := range document.Charts {
			if chart.Repo == "" {
				continue
			}
			marker := Marker{Name: name, Datasource: "helm", Dependency: name, Registry: chart.Repo, FieldKind: FieldChartVersion, Current: chart.Version.Value}
			if chart.Chart != "" {
				marker.Dependency = chart.Chart
			}
			if image, ok := strings.CutPrefix(chart.Repo, "oci://"); ok {
				marker.Datasource, marker.Dependency, marker.Registry = "docker", image, ""
			}
			add(chart.Version, marker)
		}
		for name, workload := range document.Workloads {
			image, tag, _ := strings.Cut(workload.Image.Value, ":")
			if semverPattern.MatchString(tag) {
				add(workload.Image, Marker{Name: name, Datasource: "docker", Dependency: image, FieldKind: FieldImageRef, Current: tag})
			}
		}
	}
}

func BuildManifest(markers []Marker) ([]byte, error) {
	sources := map[string]any{}
	for _, marker := range markers {
		if _, exists := sources[marker.SourceID]; exists {
			continue
		}
		spec := map[string]any{"versionfilter": versionFilter(marker.Current)}
		kind := ""
		switch marker.Datasource {
		case "docker":
			kind = "dockerimage"
			spec["image"] = marker.Dependency
		case "helm":
			kind = "helmchart"
			spec["name"] = marker.Dependency
			spec["url"] = marker.Registry
		case "git":
			kind = "gittag"
			spec["url"] = marker.Dependency
			spec["lsremote"] = true
		default:
			return nil, fmt.Errorf("unsupported datasource %q for %s", marker.Datasource, marker.File)
		}
		sources[marker.SourceID] = map[string]any{"name": marker.Name, "kind": kind, "spec": spec}
	}
	return yaml.Marshal(map[string]any{"name": "Homelab Updatecli", "sources": sources})
}

func nextTargetLine(lines []string, markerIndex int) (string, int) {
	limit := min(len(lines), markerIndex+8)
	for index := markerIndex + 1; index < limit; index++ {
		trimmed := strings.TrimSpace(lines[index])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "{%") || strings.HasPrefix(trimmed, "{#") {
			continue
		}
		return lines[index], index
	}
	return "", -1
}

func scalarValue(raw string) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	quoted := len(trimmed) >= 2 && ((trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') || (trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\''))
	var node struct {
		Value string `yaml:"value"`
	}
	if err := yaml.Unmarshal([]byte("value: "+trimmed+"\n"), &node); err != nil {
		return "", false, err
	}
	return node.Value, quoted, nil
}

func detectFieldKind(field, value, datasource, dependency string) FieldKind {
	switch field {
	case "chartVersion":
		return FieldChartVersion
	case "sourceImage":
		return FieldSourceImage
	case "ref":
		if datasource == "git" {
			return FieldRef
		}
	}
	if datasource != "docker" {
		return ""
	}
	image := strings.TrimPrefix(value, "docker.io/")
	dependency = strings.TrimPrefix(dependency, "docker.io/")
	if strings.HasPrefix(image, dependency+":") || strings.HasPrefix(image, dependency+"@") {
		return FieldImageRef
	}
	return FieldTag
}

func categoryFor(kind FieldKind) string {
	switch kind {
	case FieldChartVersion:
		return "chart"
	case FieldRef:
		return "source"
	case FieldSourceImage:
		return "build"
	default:
		return "image"
	}
}

func markerValues(raw string) (map[string]string, error) {
	words, err := shellWords(raw)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, word := range words {
		key, value, ok := strings.Cut(word, "=")
		if ok {
			values[key] = value
		}
	}
	return values, nil
}

func parseBool(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func shellWords(raw string) ([]string, error) {
	var words []string
	var current strings.Builder
	var quote rune
	escaped := false
	flush := func() {
		if current.Len() > 0 {
			words = append(words, current.String())
			current.Reset()
		}
	}
	for _, char := range raw {
		if escaped {
			current.WriteRune(char)
			escaped = false
			continue
		}
		if char == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if char == quote {
				quote = 0
			} else {
				current.WriteRune(char)
			}
			continue
		}
		if char == '\'' || char == '"' {
			quote = char
			continue
		}
		if unicode.IsSpace(char) {
			flush()
			continue
		}
		current.WriteRune(char)
	}
	if escaped || quote != 0 {
		return nil, fmt.Errorf("unterminated quoted value")
	}
	flush()
	return words, nil
}

type sourceKey struct {
	Datasource string
	Dependency string
	Registry   string
	Current    string
}

func sourceFingerprint(marker Marker) sourceKey {
	return sourceKey{Datasource: marker.Datasource, Dependency: marker.Dependency, Registry: marker.Registry, Current: marker.Current}
}

func versionFilter(current string) map[string]any {
	if semverPattern.MatchString(current) {
		return map[string]any{"kind": "regex/semver", "regex": `^v?(\d+\.\d+\.\d+)$`, "pattern": "*"}
	}
	return map[string]any{"kind": "regex", "pattern": "^" + regexp.QuoteMeta(current) + "$"}
}

func slugify(value string) string {
	var result strings.Builder
	separator := false
	for _, char := range strings.ToLower(value) {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' {
			if separator && result.Len() > 0 {
				result.WriteByte('-')
			}
			result.WriteRune(char)
			separator = false
		} else {
			separator = true
		}
	}
	if result.Len() == 0 {
		return "item"
	}
	return result.String()
}
