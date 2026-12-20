package hostupdate

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var k3sVersion = regexp.MustCompile(`^v1\.([0-9]+)\.([0-9]+)\+k3s([0-9]+)$`)
var versionArg = regexp.MustCompile(`(?m)^ARG K3S_VERSION=([^\s]+)$`)

func allowedVersion(old, next string) bool {
	a, b := k3sVersion.FindStringSubmatch(old), k3sVersion.FindStringSubmatch(next)
	if a == nil || b == nil {
		return false
	}
	for i := 1; i < len(a); i++ {
		x, e := strconv.Atoi(a[i])
		y, f := strconv.Atoi(b[i])
		if e != nil || f != nil || y < x || i == 1 && y-x > 1 {
			return false
		}
		if y > x {
			return true
		}
	}
	return true
}

// Read the version from the immutable build source selected by the verified release.
func targetVersion(ctx context.Context, r Release, kairosMinor string) (string, error) {
	data, err := sourceDockerfile(ctx, r, kairosMinor, "Dockerfile")
	if err != nil {
		return "", err
	}
	m := versionArg.FindAllSubmatch(data, -1)
	if len(m) != 1 || !k3sVersion.Match(m[0][1]) {
		return "", blocked
	}
	return string(m[0][1]), nil
}
func sourceDockerfile(ctx context.Context, r Release, kairosMinor, path string) ([]byte, error) {
	if !commitID.MatchString(r.Source) {
		return nil, blocked
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://raw.githubusercontent.com/sphr2k/platform/"+r.Source+"/projects/kairos/"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	pins := regexp.MustCompile(`quay.io/kairos/kairos-init:v([0-9]+[.][0-9]+[.][0-9]+)@sha256:`).FindAllSubmatch(data, -1)
	if len(pins) == 0 || kairosMinor == "" {
		return nil, blocked
	}
	for _, pin := range pins {
		if !strings.HasPrefix(string(pin[1]), kairosMinor+".") {
			return nil, blocked
		}
	}
	if err != nil || resp.StatusCode != 200 || len(data) > 65536 {
		return nil, blocked
	}
	return data, nil
}

var minorPattern = regexp.MustCompile(`^1\.[1-9][0-9]*$`)

func ValidMinor(s string) bool { return minorPattern.MatchString(s) }
