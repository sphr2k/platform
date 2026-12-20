package hostrecovery

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"testing"
)

func recoveryArchiveFixture(t *testing.T, variant string) []byte {
	t.Helper()
	payload := make([]byte, 64)
	copy(payload, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(payload[16:], 2)
	binary.LittleEndian.PutUint16(payload[18:], 183)
	binary.LittleEndian.PutUint32(payload[20:], 1)
	binary.LittleEndian.PutUint16(payload[52:], 64)
	var output bytes.Buffer
	compressed := gzip.NewWriter(&output)
	archive := tar.NewWriter(compressed)
	header := &tar.Header{Name: "agent", Typeflag: tar.TypeReg, Mode: 0755, Size: int64(len(payload))}
	if variant == "path traversal" {
		header.Name = "../agent"
	}
	if variant == "symlink" {
		header.Typeflag = tar.TypeSymlink
		header.Linkname = "/etc/passwd"
		header.Size = 0
	}
	if err := archive.WriteHeader(header); err != nil {
		t.Fatal(err)
	}
	if header.Typeflag == tar.TypeReg {
		if _, err := archive.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	if variant == "extra file" {
		if err := archive.WriteHeader(&tar.Header{Name: "extra", Typeflag: tar.TypeReg, Mode: 0600, Size: 0}); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	data := output.Bytes()
	if variant == "trailing data" {
		data = append(data, 1, 2, 3)
	}
	if variant == "corrupt gzip" {
		data[len(data)-8] ^= 0xff
	}
	return data
}

func TestArchiveAcceptsOnlyBoundedTargetExecutable(t *testing.T) {
	for _, variant := range []string{"success", "path traversal", "symlink", "extra file", "wrong architecture", "corrupt gzip", "trailing data"} {
		t.Run(variant, func(t *testing.T) {
			archive := recoveryArchiveFixture(t, variant)
			platform := "linux/arm64"
			if variant == "wrong architecture" {
				platform = "linux/amd64"
			}
			executable, hash, err := ExtractExecutable(archive, "agent", platform)
			if variant == "success" {
				if err != nil || len(executable) != 64 || len(hash) != 64 {
					t.Fatalf("valid executable rejected: %v", err)
				}
			} else if err == nil {
				t.Fatal("invalid recovery archive accepted")
			}
		})
	}
}
