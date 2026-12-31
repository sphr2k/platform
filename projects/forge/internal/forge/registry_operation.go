package forge

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
)

// Operation is one registry request, completely parsed. The policy decides on it and the registry gets only what
// target builds from it, so the two cannot see different requests.
type Operation struct {
	Repo, Action, MountFrom string
	Root                    bool
	path                    string
	query                   url.Values
}

// target is the path and query for the registry.
func (op Operation) target() *url.URL {
	return &url.URL{Path: op.path, RawQuery: op.query.Encode()}
}

// The grammar of names, tags and digests in the OCI distribution and image specifications.
// https://github.com/opencontainers/distribution-spec/blob/main/spec.md#pulling-manifests
const (
	ociName   = `[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*`
	ociTag    = `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`
	ociHash   = `[a-z0-9]+(?:[+._-][a-z0-9]+)*:[a-zA-Z0-9=_-]+`
	ociUpload = `[a-zA-Z0-9_-][a-zA-Z0-9._=~-]*`
)

var (
	wholeName   = regexp.MustCompile(`^` + ociName + `$`)
	wholeTag    = regexp.MustCompile(`^` + ociTag + `$`)
	wholeDigest = regexp.MustCompile(`^` + ociHash + `$`)
	number      = regexp.MustCompile(`^[0-9]{1,9}$`)
	mediaType   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]*/[a-zA-Z0-9][a-zA-Z0-9.+_-]*$`)
)

// registryEndpoint is a supported path. The first group of path is the repository.
type registryEndpoint struct {
	path    *regexp.Regexp
	methods []string
	// push means that the endpoint needs push rights with every method. Otherwise only PUT does.
	push bool
	// query lists the parameters with their form.
	query map[string]*regexp.Regexp
	// opaque also accepts parameters that the registry put into the address itself.
	opaque bool
}

func registryPath(rest string) *regexp.Regexp {
	return regexp.MustCompile(`^/v2/(` + ociName + `)/` + rest + `$`)
}

var registryEndpoints = []registryEndpoint{
	{path: registryPath(`tags/list`), methods: []string{http.MethodGet, http.MethodHead}, query: map[string]*regexp.Regexp{"n": number, "last": wholeTag}},
	{path: registryPath(`manifests/(?:` + ociTag + `|` + ociHash + `)`), methods: []string{http.MethodGet, http.MethodHead, http.MethodPut}},
	{path: registryPath(`referrers/` + ociHash), methods: []string{http.MethodGet, http.MethodHead}, query: map[string]*regexp.Regexp{"artifactType": mediaType}},
	{path: registryPath(`blobs/` + ociHash), methods: []string{http.MethodGet, http.MethodHead}},
	{path: registryPath(`blobs/uploads/`), methods: []string{http.MethodPost}, push: true,
		query: map[string]*regexp.Regexp{"mount": wholeDigest, "from": wholeName, "digest": wholeDigest}},
	// GHCR calls its sessions blobs/upload/ID.
	{path: registryPath(`blobs/uploads?/` + ociUpload), methods: []string{http.MethodGet, http.MethodHead, http.MethodPatch, http.MethodPut}, push: true,
		query: map[string]*regexp.Regexp{"digest": wholeDigest}, opaque: true},
}

var errOperation = errors.New("unsupported OCI operation")

// ParseOperation accepts the request only if every part of its escaped path and its query is known.
func ParseOperation(method, path, rawQuery string) (Operation, error) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return Operation{}, errOperation
	}
	if path == "/v2/" && (method == http.MethodGet || method == http.MethodHead) && len(query) == 0 {
		return Operation{Root: true, path: path}, nil
	}
	for _, e := range registryEndpoints {
		match := e.path.FindStringSubmatch(path)
		if match == nil || !slices.Contains(e.methods, method) || !e.accepts(query) {
			continue
		}
		op := Operation{Repo: match[1], Action: pullAction, MountFrom: query.Get("from"), path: path, query: query}
		if e.push || method == http.MethodPut {
			op.Action = pushAction
		}
		return op, nil
	}
	return Operation{}, errOperation
}

func (e registryEndpoint) accepts(query url.Values) bool {
	for name, values := range query {
		form, known := e.query[name]
		if len(values) != 1 || known && !form.MatchString(values[0]) || !known && !e.opaque {
			return false
		}
	}
	// A mount needs the source that the policy checks. An upload session cannot start one.
	return query.Has("mount") == query.Has("from") && (!e.opaque || !query.Has("mount"))
}
