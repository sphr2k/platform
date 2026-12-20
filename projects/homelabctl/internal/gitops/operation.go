package gitops

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxRenderDeletions = 20

type ChangeSet struct {
	Added        int
	Modified     int
	Deleted      int
	Paths        []string
	BlockingRisk string
	WarningRisk  string
}

func summarizePaths(lines []string) ChangeSet {
	result := ChangeSet{}
	for _, line := range lines {
		if len(line) < 3 || line[1] != '\t' {
			continue
		}
		switch line[0] {
		case 'A':
			result.Added++
		case 'M':
			result.Modified++
		case 'D':
			result.Deleted++
		default:
			continue
		}
		result.Paths = append(result.Paths, line)
	}
	if result.Deleted > maxRenderDeletions {
		result.BlockingRisk = fmt.Sprintf("render would delete %d paths (limit: %d)", result.Deleted, maxRenderDeletions)
	} else if result.Deleted > 0 {
		result.WarningRisk = fmt.Sprintf("render deletes %d path(s)", result.Deleted)
	}
	return result
}

func allowMassDeletions(changeSet ChangeSet) ChangeSet {
	if changeSet.BlockingRisk != "" {
		changeSet.WarningRisk = fmt.Sprintf("mass-deletion override enabled: render deletes %d paths (normal limit: %d)", changeSet.Deleted, maxRenderDeletions)
		changeSet.BlockingRisk = ""
	}
	return changeSet
}

type Operation struct {
	RepoRoot           string
	GitOpsCheckout     string
	Renderer           RenderRunner
	Target             string
	GitOpsRepo         string
	GitOpsRevision     string
	KubernetesVersion  string
	AllowMassDeletions bool
	SyncLocalCheckout  bool
	BaselineReporter   func(CheckoutBaseline)
}

type RenderRunner interface {
	Render(context.Context, RenderOptions) (RenderResult, error)
}

type PlanResult struct {
	Render    RenderResult
	ChangeSet ChangeSet
}

// PreparedPlan owns the one rendered Git worktree shown to an operator before
// publishing. Close must be called when the render is not published.
type PreparedPlan struct {
	PlanResult
	preview   string
	temporary string
	baseline  string
	branch    string
	tree      string
}

// Workspace is the temporary GitOps checkout containing the prepared render.
func (prepared *PreparedPlan) Workspace() string {
	if prepared == nil {
		return ""
	}
	return prepared.preview
}

// StageChanges stages only rendered GitOps artifacts in the disposable worktree.
func (prepared *PreparedPlan) StageChanges(ctx context.Context) error {
	if prepared == nil || prepared.preview == "" {
		return fmt.Errorf("prepared GitOps render is required")
	}
	// A second stage at publish time must still detect recreated files.
	deleted, err := gitOutput(ctx, prepared.preview, "diff", "--cached", "--no-renames", "--diff-filter=D", "--name-only", "-z")
	if err != nil {
		return err
	}
	staged := make(map[string]bool)
	for _, name := range strings.Split(deleted, "\x00") {
		staged[name] = true
	}
	paths := make([]string, 0, len(prepared.ChangeSet.Paths))
	for _, change := range prepared.ChangeSet.Paths {
		_, renderPath, ok := strings.Cut(change, "\t")
		cleanPath := path.Clean(renderPath)
		if !ok || cleanPath != renderPath || !(strings.HasPrefix(cleanPath, "rendered/") || cleanPath == "root-app.yaml") {
			return fmt.Errorf("invalid rendered GitOps path %q", change)
		}
		if staged[cleanPath] {
			if _, err := os.Lstat(filepath.Join(prepared.preview, cleanPath)); os.IsNotExist(err) {
				continue
			}
		}
		paths = append(paths, cleanPath)
	}
	if len(paths) == 0 {
		return nil
	}
	return git(ctx, prepared.preview, append([]string{"add", "-A", "--"}, paths...)...)
}

func (prepared *PreparedPlan) Close() error {
	if prepared == nil || prepared.temporary == "" {
		return nil
	}
	defer os.RemoveAll(prepared.temporary)
	prepared.temporary = ""
	return git(context.Background(), prepared.preview, "worktree", "remove", "--force", prepared.preview)
}

func (operation Operation) Prepare(ctx context.Context) (*PreparedPlan, error) {
	if err := operation.validate(); err != nil {
		return nil, err
	}
	revision, err := gitOutput(ctx, operation.GitOpsCheckout, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	branch, err := gitOutput(ctx, operation.GitOpsCheckout, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return nil, err
	}
	if operation.SyncLocalCheckout {
		baseline, err := SyncCheckout(ctx, operation.GitOpsCheckout, operation.GitOpsRevision)
		if err != nil {
			return nil, err
		}
		revision = baseline.After
		if operation.BaselineReporter != nil {
			operation.BaselineReporter(baseline)
		}
	}
	temporary, err := os.MkdirTemp("", "homelab-gitops-plan-")
	if err != nil {
		return nil, err
	}
	preview := filepath.Join(temporary, "checkout")
	if err := git(ctx, operation.GitOpsCheckout, "worktree", "add", "--detach", preview, strings.TrimSpace(revision)); err != nil {
		os.RemoveAll(temporary)
		return nil, err
	}
	prepared := &PreparedPlan{preview: preview, temporary: temporary, baseline: strings.TrimSpace(revision), branch: strings.TrimSpace(branch)}
	rendered, err := operation.Renderer.Render(ctx, operation.renderOptions(preview))
	if err != nil {
		prepared.Close()
		return nil, err
	}
	if err := preserveSemanticNoops(operation.GitOpsCheckout, preview); err != nil {
		prepared.Close()
		return nil, err
	}
	changeSet, err := diffRendered(ctx, preview)
	if err != nil {
		prepared.Close()
		return nil, err
	}
	if operation.AllowMassDeletions {
		changeSet = allowMassDeletions(changeSet)
	}
	prepared.PlanResult = PlanResult{Render: rendered, ChangeSet: changeSet}
	if changeSet.BlockingRisk != "" {
		prepared.Close()
		return nil, fmt.Errorf("%s", changeSet.BlockingRisk)
	}
	if err := prepared.StageChanges(ctx); err != nil {
		prepared.Close()
		return nil, err
	}
	prepared.tree, err = gitOutput(ctx, preview, "write-tree")
	if err != nil {
		prepared.Close()
		return nil, err
	}
	return prepared, nil
}

func (operation Operation) Plan(ctx context.Context) (PlanResult, error) {
	prepared, err := operation.Prepare(ctx)
	if err != nil {
		return PlanResult{}, err
	}
	defer prepared.Close()
	return prepared.PlanResult, nil
}

// Publish commits and pushes exactly the rendered output in prepared. It does
// not invoke the renderer again after the operator confirmation.
func (operation Operation) Publish(ctx context.Context, prepared *PreparedPlan) (PlanResult, error) {
	if prepared == nil {
		return PlanResult{}, fmt.Errorf("prepared GitOps render is required")
	}
	if err := verifyPublicationCheckout(ctx, operation.GitOpsCheckout, prepared); err != nil {
		return PlanResult{}, err
	}
	remote, target, err := reviewedPublicationTarget(ctx, operation.GitOpsCheckout, prepared)
	if err != nil {
		return PlanResult{}, err
	}
	result := prepared.PlanResult
	if len(result.ChangeSet.Paths) == 0 {
		return result, nil
	}
	if err := prepared.StageChanges(ctx); err != nil {
		return result, err
	}
	tree, err := gitOutput(ctx, prepared.preview, "write-tree")
	if err != nil {
		return result, err
	}
	if tree != prepared.tree {
		return result, fmt.Errorf("prepared GitOps artifacts changed after review; prepare a new plan")
	}
	revision, err := gitOutput(ctx, operation.RepoRoot, "rev-parse", "--short", "HEAD")
	if err != nil {
		return result, err
	}
	if err := git(ctx, prepared.preview, "commit", "-m", "render: "+strings.TrimSpace(revision)); err != nil {
		return result, err
	}
	commit, err := gitOutput(ctx, prepared.preview, "rev-parse", "HEAD", "HEAD^", "HEAD^{tree}")
	if err != nil {
		return result, err
	}
	fields := strings.Fields(commit)
	if len(fields) != 3 || fields[1] != prepared.baseline || fields[2] != strings.TrimSpace(prepared.tree) {
		return result, fmt.Errorf("GitOps commit differs from the reviewed tree or its baseline; prepare a new plan")
	}
	published := fields[0]
	// The outgoing commit is a direct child of the reviewed baseline, and
	// the update succeeds only while the remote still points at that parent.
	lease := "--force-with-lease=" + target + ":" + prepared.baseline
	if err := git(ctx, prepared.preview, "push", lease, remote, published+":"+target); err != nil {
		return result, fmt.Errorf("publish reviewed GitOps revision (replan if the remote changed): %w", err)
	}
	if err := verifyPublicationCheckout(ctx, operation.GitOpsCheckout, prepared); err != nil {
		return result, fmt.Errorf("GitOps %s was pushed but the local checkout changed: %w", published, err)
	}
	if err := git(ctx, operation.GitOpsCheckout, "merge", "--ff-only", published); err != nil {
		return result, fmt.Errorf("GitOps %s was pushed but the local checkout could not fast-forward: %w", published, err)
	}
	return result, nil
}

func (operation Operation) validate() error {
	if operation.RepoRoot == "" || operation.GitOpsCheckout == "" || operation.Target == "" || operation.GitOpsRepo == "" || operation.KubernetesVersion == "" {
		return fmt.Errorf("source repository, GitOps checkout, target, GitOps repository, and Kubernetes version are required")
	}
	if _, err := os.Stat(filepath.Join(operation.GitOpsCheckout, ".git")); err != nil {
		return fmt.Errorf("GitOps checkout not found: %s", operation.GitOpsCheckout)
	}
	return nil
}

func (operation Operation) renderOptions(output string) RenderOptions {
	return RenderOptions{
		Target: operation.Target, Output: output, GitOpsRepo: operation.GitOpsRepo,
		GitOpsRevision: operation.GitOpsRevision, KubernetesVersion: operation.KubernetesVersion,
	}
}

func diffRendered(ctx context.Context, checkout string) (ChangeSet, error) {
	output, err := gitOutput(ctx, checkout, "diff", "--name-status", "--no-renames", "--", "rendered", "root-app.yaml")
	if err != nil {
		return ChangeSet{}, err
	}
	untracked, err := gitOutput(ctx, checkout, "ls-files", "--others", "--exclude-standard", "--", "rendered", "root-app.yaml")
	if err != nil {
		return ChangeSet{}, err
	}
	var lines []string
	if trimmed := strings.TrimSpace(output); trimmed != "" {
		lines = strings.Split(trimmed, "\n")
	}
	for _, path := range strings.Fields(untracked) {
		lines = append(lines, "A\t"+path)
	}
	return summarizePaths(lines), nil
}

// preserveSemanticNoops restores the baseline bytes for resources whose
// decoded Kubernetes documents are unchanged. It prevents a renderer change
// from becoming an accidental repository-wide formatting migration.
func preserveSemanticNoops(baseline, rendered string) error {
	for _, artifact := range []string{"rendered", "root-app.yaml"} {
		baselinePath := filepath.Join(baseline, artifact)
		renderedPath := filepath.Join(rendered, artifact)
		if info, err := os.Stat(baselinePath); err == nil && !info.IsDir() {
			if err := preserveFile(baselinePath, renderedPath); err != nil {
				return err
			}
			continue
		} else if err != nil && !os.IsNotExist(err) {
			return err
		}
		files, err := filesUnder(baselinePath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		for rel := range files {
			if err := preserveFile(filepath.Join(baselinePath, rel), filepath.Join(renderedPath, rel)); err != nil {
				return err
			}
		}
	}
	return nil
}

func preserveFile(baseline, rendered string) error {
	baselineContent, err := os.ReadFile(baseline)
	if err != nil {
		return err
	}
	renderedContent, err := os.ReadFile(rendered)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !semanticYAMLEqual(baselineContent, renderedContent) {
		return nil
	}
	return os.WriteFile(rendered, baselineContent, 0o644)
}

func filesUnder(root string) (map[string]struct{}, error) {
	result := map[string]struct{}{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		result[rel] = struct{}{}
		return nil
	})
	return result, err
}

func semanticYAMLEqual(left, right []byte) bool {
	leftDocs, leftOK := decodeSemanticDocuments(left)
	rightDocs, rightOK := decodeSemanticDocuments(right)
	if !leftOK || !rightOK {
		return bytes.Equal(left, right)
	}
	normalizeSemanticDocuments(leftDocs)
	normalizeSemanticDocuments(rightDocs)
	sort.Slice(leftDocs, func(i, j int) bool { return documentSortKey(leftDocs[i]) < documentSortKey(leftDocs[j]) })
	sort.Slice(rightDocs, func(i, j int) bool { return documentSortKey(rightDocs[i]) < documentSortKey(rightDocs[j]) })
	return reflect.DeepEqual(leftDocs, rightDocs)
}

func decodeSemanticDocuments(content []byte) ([]map[string]any, bool) {
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	var documents []map[string]any
	for {
		var document map[string]any
		err := decoder.Decode(&document)
		if err == io.EOF {
			return documents, true
		}
		if err != nil || document == nil {
			return nil, false
		}
		documents = append(documents, document)
	}
}

func normalizeSemanticDocuments(documents []map[string]any) {
	for _, document := range documents {
		normalizeSemanticValue(document)
		if _, clusterScoped := clusterScopedKinds[stringValue(document["kind"])]; clusterScoped {
			metadata, _ := document["metadata"].(map[string]any)
			delete(metadata, "namespace")
		}
	}
}

func normalizeSemanticValue(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if text, ok := child.(string); ok {
				typed[key] = strings.TrimSpace(text)
				continue
			}
			normalizeSemanticValue(child)
		}
	case []any:
		for _, child := range typed {
			normalizeSemanticValue(child)
		}
	}
}

func verifyPublicationCheckout(ctx context.Context, checkout string, prepared *PreparedPlan) error {
	head, err := gitOutput(ctx, checkout, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	branch, err := gitOutput(ctx, checkout, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return err
	}
	if strings.TrimSpace(head) != prepared.baseline || strings.TrimSpace(branch) != prepared.branch || prepared.branch == "HEAD" {
		return fmt.Errorf("GitOps checkout changed after review; prepare and review a new plan")
	}
	dirty, err := gitOutput(ctx, checkout, "status", "--porcelain")
	if err != nil {
		return err
	}
	if dirty != "" {
		return fmt.Errorf("GitOps checkout has local changes; prepare and review a new plan")
	}
	return nil
}

func reviewedPublicationTarget(ctx context.Context, checkout string, prepared *PreparedPlan) (string, string, error) {
	head, err := gitOutput(ctx, prepared.preview, "rev-parse", "HEAD")
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(head) != prepared.baseline {
		return "", "", fmt.Errorf("prepared GitOps checkout changed after review; prepare a new plan")
	}
	remote, err := gitOutput(ctx, checkout, "config", "--get", "branch."+prepared.branch+".remote")
	if err != nil {
		return "", "", err
	}
	target, err := gitOutput(ctx, checkout, "config", "--get", "branch."+prepared.branch+".merge")
	if err != nil {
		return "", "", err
	}
	remote, target = strings.TrimSpace(remote), strings.TrimSpace(target)
	if remote == "" || remote == "." || strings.HasPrefix(remote, "-") || !strings.HasPrefix(target, "refs/heads/") {
		return "", "", fmt.Errorf("GitOps checkout must track a remote branch")
	}
	output, err := gitOutput(ctx, checkout, "ls-remote", "--exit-code", remote, target)
	if err != nil {
		return "", "", fmt.Errorf("read reviewed GitOps remote branch: %w", err)
	}
	fields := strings.Fields(output)
	if len(fields) != 2 || fields[0] != prepared.baseline || fields[1] != target {
		return "", "", fmt.Errorf("GitOps remote changed after review of %s; prepare and review a new plan", prepared.baseline)
	}
	return remote, target, nil
}

func git(ctx context.Context, directory string, arguments ...string) error {
	_, err := gitOutput(ctx, directory, arguments...)
	return err
}

func gitOutput(ctx context.Context, directory string, arguments ...string) (string, error) {
	command := exec.CommandContext(ctx, "git", arguments...)
	command.Dir = directory
	output, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(arguments, " "), err, strings.TrimSpace(string(output)))
	}
	return string(output), nil
}
