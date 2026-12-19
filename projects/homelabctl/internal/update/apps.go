package update

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Progress func(message string)

type CommandRunner func(ctx context.Context, directory string, env []string, name string, args ...string) (stdout, stderr []byte, err error)

type Change struct {
	Marker
	Latest string
}

type ApplyResult struct {
	Targets     int
	Files       int
	Paths       []string
	SyncedPaths []string
}

type AppsPlan struct {
	Sources    int
	Targets    int
	Changes    []Change
	Unresolved []Marker
}

type AppsOperation struct {
	RepoRoot string
	Binary   string
	Timeout  time.Duration
	Run      CommandRunner
}

func (operation AppsOperation) Plan(ctx context.Context, progress Progress) (AppsPlan, error) {
	if operation.RepoRoot == "" {
		return AppsPlan{}, fmt.Errorf("repository root is required")
	}
	markers, err := DiscoverMarkers(operation.RepoRoot)
	if err != nil {
		return AppsPlan{}, err
	}
	if progress != nil {
		progress(fmt.Sprintf("discovered %d dependency markers", len(markers)))
	}
	manifest, err := BuildManifest(markers)
	if err != nil {
		return AppsPlan{}, err
	}
	temporary, err := os.MkdirTemp("", "homelab-update-plan-")
	if err != nil {
		return AppsPlan{}, err
	}
	defer os.RemoveAll(temporary)
	manifestPath := filepath.Join(temporary, "updatecli.yaml")
	if err := os.WriteFile(manifestPath, manifest, 0o600); err != nil {
		return AppsPlan{}, err
	}
	receiver, err := startReportReceiver()
	if err != nil {
		return AppsPlan{}, err
	}
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = receiver.Close(shutdown)
	}()
	binary := operation.Binary
	if binary == "" {
		binary = os.Getenv("UPDATECLI_BINARY")
		if binary == "" {
			binary = "updatecli"
		}
	}
	runner := operation.Run
	if runner == nil {
		resolved, err := exec.LookPath(binary)
		if err != nil {
			return AppsPlan{}, fmt.Errorf("updatecli binary not found: %s", binary)
		}
		binary = resolved
		runner = runCommand
	}
	timeout := operation.Timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	runContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if progress != nil {
		progress("resolving dependency updates")
	}
	_, stderr, err := runner(runContext, operation.RepoRoot, updatecliEnvironment(receiver.URL()), binary,
		"--experimental", "pipeline", "diff", "--config", manifestPath, "--unique-tmp-dir")
	if err != nil {
		if runContext.Err() == context.DeadlineExceeded {
			return AppsPlan{}, fmt.Errorf("updatecli timed out after %s", timeout)
		}
		return AppsPlan{}, fmt.Errorf("updatecli failed: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	report, ok := receiver.Report()
	if !ok {
		return AppsPlan{}, fmt.Errorf("updatecli completed without publishing a report")
	}
	plan := AppsPlan{Sources: len(report.Sources), Targets: len(markers)}
	for _, marker := range markers {
		source, exists := report.Sources[marker.SourceID]
		if !exists || !sourceSucceeded(source.Result) || source.Information == "" {
			plan.Unresolved = append(plan.Unresolved, marker)
			continue
		}
		if source.Information != marker.Current {
			plan.Changes = append(plan.Changes, Change{Marker: marker, Latest: source.Information})
		}
	}
	return plan, nil
}

func (operation AppsOperation) Apply(ctx context.Context, plan AppsPlan) (ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	paths, err := changedVendirPaths(operation.RepoRoot, plan.Changes)
	if err != nil {
		return ApplyResult{}, err
	}
	if len(paths) == 0 {
		return ApplyChanges(operation.RepoRoot, plan.Changes)
	}
	workspace, err := os.MkdirTemp("", "homelab-app-update-")
	if err != nil {
		return ApplyResult{}, err
	}
	defer os.RemoveAll(workspace)
	inputs, err := stageAppsInputs(operation.RepoRoot, workspace, plan.Changes, paths)
	if err != nil {
		return ApplyResult{}, err
	}
	before, err := snapshotPlatformTree(workspace)
	if err != nil {
		return ApplyResult{}, err
	}
	result, err := ApplyChanges(workspace, plan.Changes)
	if err != nil {
		return ApplyResult{}, err
	}
	timeout := operation.Timeout
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	runContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	runner := operation.Run
	if runner == nil {
		runner = runCommand
	}
	args := []string{"sync", "--chdir", workspace, "--lazy=false", "--lock-file", "vendir.lock.yml"}
	for _, path := range paths {
		args = append(args, "--directory", path)
	}
	_, stderr, err := runner(runContext, workspace, os.Environ(), "vendir", args...)
	if err != nil {
		if runContext.Err() != nil {
			err = runContext.Err()
		}
		return ApplyResult{}, fmt.Errorf("vendir sync failed; checkout unchanged: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	if err := runContext.Err(); err != nil {
		return ApplyResult{}, err
	}
	after, err := snapshotPlatformTree(workspace)
	if err != nil {
		return ApplyResult{}, err
	}
	if err := runContext.Err(); err != nil {
		return ApplyResult{}, err
	}
	if err := publishAppsWorkspace(runContext, operation.RepoRoot, before, after, inputs, paths); err != nil {
		return ApplyResult{}, err
	}
	result.SyncedPaths = append(paths, "vendir.lock.yml")
	return result, nil
}

func runCommand(ctx context.Context, directory string, env []string, name string, args ...string) ([]byte, []byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Dir = directory
	command.Env = env
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func updatecliEnvironment(reportURL string) []string {
	environment := os.Environ()
	environment = setEnvironment(environment, "UPDATECLI_UDASH_API_URL", reportURL)
	environment = setEnvironment(environment, "UPDATECLI_UDASH_URL", reportURL)
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		values := environmentValue(environment, name)
		for _, host := range []string{"localhost", "127.0.0.1"} {
			if !containsCSV(values, host) {
				if values != "" {
					values += ","
				}
				values += host
			}
		}
		environment = setEnvironment(environment, name, values)
	}
	return environment
}

func sourceSucceeded(result string) bool {
	return strings.TrimSpace(result) == "✔"
}

type reportSource struct {
	Result      string
	Information string
}

type pipelineReport struct {
	ID      string
	Sources map[string]reportSource
}

type reportReceiver struct {
	listener net.Listener
	server   *http.Server
	mu       sync.Mutex
	report   *pipelineReport
}

func startReportReceiver() (*reportReceiver, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen for updatecli report: %w", err)
	}
	receiver := &reportReceiver{listener: listener}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(writer http.ResponseWriter, _ *http.Request) {
		writeJSON(writer, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /pipeline/reports", receiver.receive)
	receiver.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = receiver.server.Serve(listener) }()
	return receiver, nil
}

func (receiver *reportReceiver) URL() string {
	return "http://" + receiver.listener.Addr().String()
}

func (receiver *reportReceiver) Close(ctx context.Context) error {
	return receiver.server.Shutdown(ctx)
}

func (receiver *reportReceiver) Report() (pipelineReport, bool) {
	receiver.mu.Lock()
	defer receiver.mu.Unlock()
	if receiver.report == nil {
		return pipelineReport{}, false
	}
	return *receiver.report, true
}

func (receiver *reportReceiver) receive(writer http.ResponseWriter, request *http.Request) {
	defer request.Body.Close()
	var report pipelineReport
	if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid report: " + err.Error()})
		return
	}
	receiver.mu.Lock()
	receiver.report = &report
	receiver.mu.Unlock()
	writeJSON(writer, http.StatusOK, map[string]string{"ReportID": report.ID, "Message": "stored"})
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

var patchLinePattern = regexp.MustCompile(`^(\s*)([A-Za-z0-9_.-]+):(\s*)(.+?)(\s*)$`)

func ApplyChanges(repoRoot string, changes []Change) (ApplyResult, error) {
	files := map[string][]Change{}
	for _, change := range changes {
		files[change.File] = append(files[change.File], change)
	}
	result := ApplyResult{}
	paths := make([]string, 0, len(files))
	for relative := range files {
		paths = append(paths, relative)
	}
	sort.Strings(paths)
	for _, relative := range paths {
		fileChanges := files[relative]
		path := filepath.Join(repoRoot, filepath.FromSlash(relative))
		content, err := os.ReadFile(path)
		if err != nil {
			return ApplyResult{}, fmt.Errorf("read update target %s: %w", relative, err)
		}
		lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
		changed := false
		for _, change := range fileChanges {
			index := change.Line - 1
			if index < 0 || index >= len(lines) {
				return ApplyResult{}, fmt.Errorf("line %d out of range for %s", change.Line, relative)
			}
			current, err := targetCurrent(lines[index], change.FieldKind)
			if err != nil {
				return ApplyResult{}, fmt.Errorf("read %s:%d: %w", relative, change.Line, err)
			}
			if current != change.Current {
				return ApplyResult{}, fmt.Errorf("target %s:%d changed since planning: expected %s, found %s", relative, change.Line, change.Current, current)
			}
			updated, err := patchTargetLine(lines[index], change)
			if err != nil {
				return ApplyResult{}, fmt.Errorf("patch %s:%d: %w", relative, change.Line, err)
			}
			if updated != lines[index] {
				lines[index] = updated
				changed = true
				result.Targets++
			}
		}
		if changed {
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
				return ApplyResult{}, fmt.Errorf("write update target %s: %w", relative, err)
			}
			result.Files++
			result.Paths = append(result.Paths, relative)
		}
	}
	return result, nil
}

func targetCurrent(line string, kind FieldKind) (string, error) {
	parts := patchLinePattern.FindStringSubmatch(line)
	if parts == nil {
		return "", fmt.Errorf("unsupported target line")
	}
	value, _, err := scalarValue(parts[4])
	if err != nil {
		return "", err
	}
	if kind != FieldImageRef && kind != FieldSourceImage {
		return value, nil
	}
	match := imageTagPattern.FindStringSubmatch(value)
	if match == nil {
		return "", fmt.Errorf("target does not contain a patchable image reference")
	}
	return match[1], nil
}

func patchTargetLine(line string, change Change) (string, error) {
	parts := patchLinePattern.FindStringSubmatch(line)
	if parts == nil {
		return "", fmt.Errorf("unsupported target line")
	}
	if change.Latest == "" {
		return "", fmt.Errorf("latest version is empty")
	}
	value := ""
	switch change.FieldKind {
	case FieldChartVersion, FieldTag, FieldRef:
		value = change.Latest
		if change.Quoted {
			value = strconv.Quote(value)
		}
	case FieldImageRef, FieldSourceImage:
		var err error
		value, err = patchImageTag(parts[4], change.Latest)
		if err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unsupported field kind %q", change.FieldKind)
	}
	return parts[1] + parts[2] + ":" + parts[3] + value + parts[5], nil
}

func patchImageTag(value, latest string) (string, error) {
	imageStart := 0
	prefix := ""
	if len(value) > 0 && (value[0] == '"' || value[0] == '\'') {
		prefix = value[:1]
		imageStart = 1
	}
	imageEnd := len(value)
	for index, char := range value[imageStart:] {
		if char == '"' || char == '\'' || char == ' ' || char == '\t' {
			imageEnd = imageStart + index
			break
		}
	}
	image := value[imageStart:imageEnd]
	digest := ""
	if index := strings.Index(image, "@sha256:"); index >= 0 {
		digest = image[index:]
		image = image[:index]
	}
	separator := strings.LastIndex(image, ":")
	if separator < strings.LastIndex(image, "/") {
		return "", fmt.Errorf("target does not contain a patchable image tag")
	}
	return prefix + image[:separator+1] + latest + digest + value[imageEnd:], nil
}

func setEnvironment(environment []string, name, value string) []string {
	prefix := name + "="
	for index := range environment {
		if strings.HasPrefix(environment[index], prefix) {
			environment[index] = prefix + value
			return environment
		}
	}
	return append(environment, prefix+value)
}

func environmentValue(environment []string, name string) string {
	prefix := name + "="
	for _, item := range environment {
		if strings.HasPrefix(item, prefix) {
			return strings.TrimPrefix(item, prefix)
		}
	}
	return ""
}

func containsCSV(values, expected string) bool {
	for _, value := range strings.Split(values, ",") {
		if value == expected {
			return true
		}
	}
	return false
}
