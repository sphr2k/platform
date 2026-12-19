package update

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type PlatformChange struct {
	Path   string
	Action string
}

type PlatformPlan struct {
	Current   string
	Next      string
	Changes   []PlatformChange
	Consumers []PlatformConsumer
}

func (plan PlatformPlan) Empty() bool { return len(plan.Changes) == 0 }

type PlatformResult struct {
	Before string
	After  string
	Paths  []string
}

type PlatformOperation struct {
	RepoRoot string
	Run      CommandRunner
}

type platformFileState struct {
	Mode fs.FileMode
	Data []byte
	Link string
}

type PlatformPrepared struct {
	Plan      PlatformPlan
	workspace string
	before    map[string]platformFileState
	after     map[string]platformFileState
	sources   []platformSource
	repoRoot  string
}

func (prepared *PlatformPrepared) Close() error {
	if prepared == nil || prepared.workspace == "" {
		return nil
	}
	err := os.RemoveAll(filepath.Dir(prepared.workspace))
	prepared.workspace = ""
	return err
}

// Plan runs the real resolver/transform path in an isolated workspace and then
// discards it. It is compatibility-friendly for older callers; canonical CLI
// paths use Prepare directly so apply can materialize the exact prepared state.
func (operation PlatformOperation) Plan() (PlatformPlan, error) {
	prepared, err := operation.Prepare(context.Background(), nil)
	if err != nil {
		return PlatformPlan{}, err
	}
	defer prepared.Close()
	return prepared.Plan, nil
}

func (operation PlatformOperation) Prepare(ctx context.Context, progress Progress) (*PlatformPrepared, error) {
	if operation.RepoRoot == "" {
		return nil, fmt.Errorf("repository root is required")
	}
	root, err := filepath.Abs(operation.RepoRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve repository root: %w", err)
	}
	temporary, err := os.MkdirTemp("", "homelab-platform-plan-")
	if err != nil {
		return nil, err
	}
	workspace := filepath.Join(temporary, "repo")
	cleanup := func(err error) (*PlatformPrepared, error) {
		_ = os.RemoveAll(temporary)
		return nil, err
	}
	if progress != nil {
		progress("copying repository into isolated platform-component workspace")
	}
	if err := copyPlatformRepository(root, workspace); err != nil {
		return cleanup(err)
	}
	before, err := snapshotPlatformTree(workspace)
	if err != nil {
		return cleanup(err)
	}
	for _, name := range []string{"vendir.yml", "vendir.lock.yml"} {
		if state, ok := before[name]; ok && state.Mode&os.ModeSymlink != 0 {
			return cleanup(fmt.Errorf("%s must be a regular file", name))
		}
	}
	config, err := readPlatformYAML(filepath.Join(workspace, "vendir.yml"))
	if err != nil {
		return cleanup(err)
	}
	sources, err := platformSources(config)
	if err != nil {
		return cleanup(err)
	}
	for _, source := range sources {
		for path, state := range before {
			if state.Mode&os.ModeSymlink != 0 && (path == source.path || strings.HasPrefix(source.path, path+"/")) {
				return cleanup(fmt.Errorf("HPC consumer %s has symlink ancestor %s", source.path, path))
			}
		}
	}
	lock, err := readPlatformYAML(filepath.Join(workspace, "vendir.lock.yml"))
	if os.IsNotExist(err) {
		lock = &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
		setYAMLField(lock.Content[0], "apiVersion", yamlScalar("vendir.k14s.io/v1alpha1"))
		setYAMLField(lock.Content[0], "kind", yamlScalar("LockConfig"))
		err = nil
	}
	if err != nil {
		return cleanup(err)
	}
	unrelatedBefore, err := unrelatedPlatformLocks(lock, sources)
	if err != nil {
		return cleanup(err)
	}
	target, err := operation.resolvePlatformBundle(ctx, workspace, progress)
	if err != nil {
		return cleanup(err)
	}
	consumers, err := pinPlatformSources(config, lock, sources, target)
	if err != nil {
		return cleanup(err)
	}
	if err := writePlatformYAML(filepath.Join(workspace, "vendir.yml"), config); err != nil {
		return cleanup(err)
	}
	if err := writePlatformYAML(filepath.Join(workspace, "vendir.lock.yml"), lock); err != nil {
		return cleanup(err)
	}
	if progress != nil {
		progress(fmt.Sprintf("synchronizing %d HPC consumers at %s", len(sources), target.String()))
	}
	args := []string{"sync", "--chdir", workspace, "--locked", "--lazy=false", "--lock-file", "vendir.lock.yml"}
	for _, source := range sources {
		args = append(args, "--directory", source.path)
	}
	if err := operation.runVendir(ctx, workspace, args...); err != nil {
		return cleanup(err)
	}
	resolvedLock, err := readPlatformYAML(filepath.Join(workspace, "vendir.lock.yml"))
	if err != nil {
		return cleanup(err)
	}
	unrelatedAfter, err := unrelatedPlatformLocks(resolvedLock, sources)
	if err != nil {
		return cleanup(err)
	}
	if !reflect.DeepEqual(unrelatedBefore, unrelatedAfter) {
		return cleanup(fmt.Errorf("vendir changed unrelated lock consumers"))
	}
	for _, source := range sources {
		resolved, err := lockedPlatformBundle(resolvedLock, source)
		if err != nil {
			return cleanup(err)
		}
		if resolved != target {
			return cleanup(fmt.Errorf("consumer %s resolved %s instead of %s", source.path, resolved, target))
		}
	}
	after, err := snapshotPlatformTree(workspace)
	if err != nil {
		return cleanup(err)
	}
	changes := diffPlatformTrees(before, after)
	for _, change := range changes {
		if !platformPathSelected(change.Path, sources) {
			return cleanup(fmt.Errorf("vendir changed unrelated path %s", change.Path))
		}
	}
	return &PlatformPrepared{
		Plan:      PlatformPlan{Current: aggregatePlatformRefs(consumers), Next: target.String(), Consumers: consumers, Changes: changes},
		workspace: workspace, before: before, after: after, sources: sources, repoRoot: root,
	}, nil
}

func (operation PlatformOperation) ApplyPrepared(ctx context.Context, prepared *PlatformPrepared, progress Progress) (PlatformResult, error) {
	if prepared == nil || prepared.workspace == "" {
		return PlatformResult{}, fmt.Errorf("prepared platform component state is required")
	}
	if err := ctx.Err(); err != nil {
		return PlatformResult{}, err
	}
	root, err := filepath.Abs(operation.RepoRoot)
	if err != nil {
		return PlatformResult{}, err
	}
	current, err := snapshotPlatformTree(root)
	if err != nil {
		return PlatformResult{}, err
	}
	if root != prepared.repoRoot {
		return PlatformResult{}, fmt.Errorf("prepared platform state belongs to a different repository")
	}
	for _, change := range diffPlatformTrees(prepared.before, current) {
		if platformPathSelected(change.Path, prepared.sources) {
			return PlatformResult{}, fmt.Errorf("platform component input %s changed since planning", change.Path)
		}
	}

	if progress != nil && !prepared.Plan.Empty() {
		progress("materializing prepared platform component changes")
	}
	paths := make([]string, 0, len(prepared.Plan.Changes))
	for _, change := range prepared.Plan.Changes {
		if err := ctx.Err(); err != nil {
			return PlatformResult{}, err
		}
		path := filepath.Join(root, filepath.FromSlash(change.Path))
		state, exists := prepared.after[change.Path]
		if !exists {
			if err := os.RemoveAll(path); err != nil {
				return PlatformResult{}, fmt.Errorf("delete %s: %w", change.Path, err)
			}
		} else if err := materializePlatformState(path, state); err != nil {
			return PlatformResult{}, fmt.Errorf("write %s: %w", change.Path, err)
		}
		paths = append(paths, change.Path)
	}
	return PlatformResult{Before: prepared.Plan.Current, After: prepared.Plan.Next, Paths: paths}, nil
}

// Apply remains for compatibility callers. It still applies an exact prepared
// result; canonical CLI apply prepares once before confirmation and calls
// ApplyPrepared directly.
func (operation PlatformOperation) Apply(ctx context.Context, progress Progress) (PlatformResult, error) {
	prepared, err := operation.Prepare(ctx, progress)
	if err != nil {
		return PlatformResult{}, err
	}
	defer prepared.Close()
	return operation.ApplyPrepared(ctx, prepared, progress)
}

func copyPlatformRepository(source, destination string) error {
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if relative == ".git" && entry.IsDir() {
			return filepath.SkipDir
		}
		target := filepath.Join(destination, relative)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		switch {
		case entry.IsDir():
			return os.MkdirAll(target, info.Mode().Perm())
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.Symlink(link, target)
		case info.Mode().IsRegular():
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			input, err := os.Open(path)
			if err != nil {
				return err
			}
			output, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm())
			if err != nil {
				input.Close()
				return err
			}
			_, copyErr := io.Copy(output, input)
			closeOutErr := output.Close()
			closeInErr := input.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeOutErr != nil {
				return closeOutErr
			}
			return closeInErr
		default:
			return nil
		}
	})
}

func snapshotPlatformTree(root string) (map[string]platformFileState, error) {
	result := map[string]platformFileState{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if relative == "." {
			return nil
		}
		if relative == ".git" && entry.IsDir() {
			return filepath.SkipDir
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		key := filepath.ToSlash(relative)
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			result[key] = platformFileState{Mode: info.Mode(), Link: link}
		case info.Mode().IsRegular():
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			result[key] = platformFileState{Mode: info.Mode(), Data: content}
		}
		return nil
	})
	return result, err
}

func platformStateEqual(left, right platformFileState) bool {
	return left.Mode.Type() == right.Mode.Type() && left.Mode.Perm() == right.Mode.Perm() && left.Link == right.Link && bytes.Equal(left.Data, right.Data)
}

func diffPlatformTrees(before, after map[string]platformFileState) []PlatformChange {
	keys := map[string]struct{}{}
	for path := range before {
		keys[path] = struct{}{}
	}
	for path := range after {
		keys[path] = struct{}{}
	}
	paths := make([]string, 0, len(keys))
	for path := range keys {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	changes := make([]PlatformChange, 0)
	for _, path := range paths {
		old, oldOK := before[path]
		newState, newOK := after[path]
		action := ""
		switch {
		case !oldOK && newOK:
			action = "add"
		case oldOK && !newOK:
			action = "delete"
		case oldOK && newOK && !platformStateEqual(old, newState):
			action = "modify"
		}
		if action != "" {
			changes = append(changes, PlatformChange{Path: path, Action: action})
		}
	}
	return changes
}

func materializePlatformState(path string, state platformFileState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	if state.Mode&os.ModeSymlink != 0 {
		return os.Symlink(state.Link, path)
	}
	return os.WriteFile(path, state.Data, state.Mode.Perm())
}

func PlatformBundleRef(lockFile string) (string, error) {
	lock, err := readPlatformYAML(lockFile)
	if os.IsNotExist(err) {
		return "unknown", nil
	}
	if err != nil {
		return "", err
	}
	directories := yamlField(lock, "directories")
	if directories == nil {
		return "unknown", nil
	}
	var consumers []PlatformConsumer
	for _, directory := range directories.Content {
		contents := yamlField(directory, "contents")
		if contents == nil {
			continue
		}
		for _, content := range contents.Content {
			bundle := yamlField(content, "imgpkgBundle")
			image := yamlString(bundle, "image")
			if bundleRepository(image) != platformBundleRepository {
				continue
			}
			ref := platformBundle{tag: yamlString(bundle, "tag"), image: image}
			consumers = append(consumers, PlatformConsumer{Current: ref.String()})
		}
	}
	return aggregatePlatformRefs(consumers), nil
}
