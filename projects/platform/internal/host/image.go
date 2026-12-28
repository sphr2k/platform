package host

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ulikunitz/xz"
)

// openSUSEKey is the signing key of the openSUSE project,
// AD48 5664 E901 B867 051A B15F 35A2 F86E 29B7 00A4.
//
//go:embed opensuse.asc
var openSUSEKey []byte

const appliances = "https://download.opensuse.org/distribution/leap/"

// imageVariant names the image of the immutable openSUSE Leap that a host starts from. At home, arm64 is a Raspberry Pi.
func imageVariant(architecture string, atOracle bool) string {
	switch {
	case architecture == "amd64":
		return "x86_64-Base"
	case atOracle:
		return "aarch64-Base"
	default:
		return "aarch64-RaspberryPi"
	}
}

// downloadImage writes the unpacked official image and checks it against the signed checksum.
func downloadImage(ctx context.Context, version, variant string, to *os.File) error {
	name := "Leap-" + version + "-Immutable." + variant + ".raw.xz"
	url := appliances + version + "/appliances/" + name
	sums, err := fetch(ctx, url+".sha256")
	if err != nil {
		return err
	}
	signature, err := fetch(ctx, url+".sha256.asc")
	if err != nil {
		return err
	}
	want, err := signedChecksum(sums, signature, name)
	if err != nil {
		return err
	}
	body, err := get(ctx, url)
	if err != nil {
		return err
	}
	defer body.Close()
	// Mirrors hang up while an empty part of the disk is unpacked, so the download comes first.
	compressed, err := os.CreateTemp(filepath.Dir(to.Name()), name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(compressed.Name())
	defer compressed.Close()
	digest := sha256.New()
	if _, err := io.Copy(io.MultiWriter(compressed, digest), body); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if hex.EncodeToString(digest.Sum(nil)) != want {
		return errors.New(name + " does not match its signed checksum")
	}
	if _, err := compressed.Seek(0, io.SeekStart); err != nil {
		return err
	}
	content, err := xz.NewReader(bufio.NewReaderSize(compressed, 1<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return writeSparse(to, content)
}

func signedChecksum(sums, signature []byte, name string) (string, error) {
	keys, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(openSUSEKey))
	if err != nil {
		return "", err
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(keys, bytes.NewReader(sums), bytes.NewReader(signature), nil); err != nil {
		return "", fmt.Errorf("signature of %s: %w", name, err)
	}
	fields := strings.Fields(string(sums))
	if len(fields) != 2 || fields[1] != name {
		return "", errors.New("unexpected checksum file of " + name)
	}
	return fields[0], nil
}

func get(ctx context.Context, url string) (io.ReadCloser, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// Some mirrors refuse the default name of Go.
	request.Header.Set("User-Agent", "platformctl")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("%s: %s", url, response.Status)
	}
	return response.Body, nil
}

func fetch(ctx context.Context, url string) ([]byte, error) {
	body, err := get(ctx, url)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return io.ReadAll(io.LimitReader(body, 64<<10))
}

// writeSparse leaves holes for empty blocks. Most of a disk image is empty.
func writeSparse(to *os.File, from io.Reader) error {
	block, empty := make([]byte, 1<<20), make([]byte, 1<<20)
	size := int64(0)
	for {
		n, err := io.ReadFull(from, block)
		if n > 0 && !bytes.Equal(block[:n], empty[:n]) {
			if _, err := to.WriteAt(block[:n], size); err != nil {
				return err
			}
		}
		size += int64(n)
		switch {
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return to.Truncate(size)
		case err != nil:
			return err
		}
	}
}
