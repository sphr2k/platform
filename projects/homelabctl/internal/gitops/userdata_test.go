package gitops

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"math/rand"
	"strings"
	"testing"
)

func userDataDocument(encoded string) map[string]any {
	return map[string]any{"apiVersion": "oci.oraclecloud.com/v1beta1", "kind": "OCINodeClass", "metadata": map[string]any{"annotations": map[string]any{"homelab.sphr2k.io/user-data-compression": "gzip"}}, "spec": map[string]any{"metadata": map[string]any{"user_data": encoded}}}
}

func TestUserDataCompressionRoundTripAndDeterminism(t *testing.T) {
	raw := []byte("#!/usr/bin/python3\n" + strings.Repeat("print('bootstrap')\n", 4000))
	first := userDataDocument(base64.StdEncoding.EncodeToString(raw))
	second := userDataDocument(base64.StdEncoding.EncodeToString(raw))
	for _, doc := range []map[string]any{first, second} {
		if err := compressUserData(doc); err != nil {
			t.Fatal(err)
		}
	}
	encoded := mapping(mapping(first, "spec"), "metadata")["user_data"].(string)
	if encoded != mapping(mapping(second, "spec"), "metadata")["user_data"] {
		t.Fatal("compression must be deterministic")
	}
	packed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	restored, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = reader.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, raw) || len(encoded) >= 32768 {
		t.Fatal("compressed transport did not preserve a large bootstrap within its budget")
	}
}

func TestUserDataCompressionRejectsInvalidInputAndRequiresOptIn(t *testing.T) {
	doc := userDataDocument("invalid base64")
	if err := compressUserData(doc); err == nil {
		t.Fatal("invalid transport must fail")
	}
	delete(mapping(doc, "metadata"), "annotations")
	if err := compressUserData(doc); err != nil {
		t.Fatalf("unannotated resource was changed: %v", err)
	}
}

func TestUserDataCompressionRejectsOversizeTransport(t *testing.T) {
	raw := make([]byte, 48*1024)
	if _, err := rand.New(rand.NewSource(1)).Read(raw); err != nil {
		t.Fatal(err)
	}
	doc := userDataDocument(base64.StdEncoding.EncodeToString(raw))
	if err := compressUserData(doc); err == nil || !strings.Contains(err.Error(), "32 KiB") {
		t.Fatalf("expected explicit transport budget failure, got %v", err)
	}
}
