package hostrecovery

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"strings"
)

// ExtractExecutable accepts the existing single-root-executable OCI CLI format.
// No archive pathname is ever written to the operator or remote filesystem.
func ExtractExecutable(archive []byte, binaryName, platform string) ([]byte, string, error) {
	if len(archive) == 0 || len(archive) > maxArchive || path.Base(binaryName) != binaryName || binaryName == "." || binaryName == "" || strings.ContainsAny(binaryName, "\\\x00\r\n") {
		return nil, "", errors.New("invalid recovery archive input")
	}
	input := bytes.NewReader(archive)
	compressed, err := gzip.NewReader(input)
	if err != nil {
		return nil, "", err
	}
	defer compressed.Close()
	compressed.Multistream(false)
	reader := tar.NewReader(compressed)
	header, err := reader.Next()
	if err != nil {
		return nil, "", err
	}
	if header.Name != binaryName || header.Typeflag != tar.TypeReg || header.Mode&0111 == 0 || header.Size < 1 || header.Size > maxArchive {
		return nil, "", errors.New("recovery archive must contain its single root executable")
	}
	binary, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
	if err != nil || int64(len(binary)) != header.Size {
		return nil, "", errors.New("incomplete recovery executable")
	}
	if _, err = reader.Next(); err != io.EOF {
		return nil, "", errors.New("recovery archive contains extra material")
	}
	trailing, err := io.Copy(io.Discard, io.LimitReader(compressed, maxMetadata+1))
	if err != nil {
		return nil, "", err
	}
	if input.Len() != 0 {
		return nil, "", errors.New("recovery archive contains trailing compressed material")
	}
	if trailing > maxMetadata {
		return nil, "", errors.New("recovery archive has oversized trailing data")
	}
	image, err := elf.NewFile(bytes.NewReader(binary))
	if err != nil {
		return nil, "", err
	}
	architecture := ""
	if image.Class == elf.ELFCLASS64 && image.Data == elf.ELFDATA2LSB {
		switch image.Machine {
		case elf.EM_X86_64:
			architecture = "amd64"
		case elf.EM_AARCH64:
			architecture = "arm64"
		}
	}
	if architecture == "" || platform != "linux/"+architecture {
		return nil, "", errors.New("recovery executable platform mismatch")
	}
	sum := sha256.Sum256(binary)
	return binary, hex.EncodeToString(sum[:]), nil
}
