package gitops

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"strings"
)

const userDataCompressionAnnotation = "homelab.sphr2k.io/user-data-compression"

// Compression is opt-in so the source retains readable cloud-init templates.
func compressUserData(doc map[string]any) error {
	metadata, _ := doc["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	mode := stringValue(annotations[userDataCompressionAnnotation])
	if mode == "" {
		return nil
	}
	if mode != "gzip" || doc["kind"] != "OCINodeClass" || !strings.HasPrefix(stringValue(doc["apiVersion"]), "oci.oraclecloud.com/") {
		return fmt.Errorf("%s requires an OCI NodeClass and gzip encoding", userDataCompressionAnnotation)
	}
	spec, _ := doc["spec"].(map[string]any)
	instanceMetadata, _ := spec["metadata"].(map[string]any)
	raw, err := base64.StdEncoding.DecodeString(stringValue(instanceMetadata["user_data"]))
	if err != nil || len(raw) == 0 {
		return fmt.Errorf("OCI NodeClass user_data must contain nonempty base64 cloud-init")
	}
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	// The default zero timestamp and empty name make repeated renders identical.
	if _, err = writer.Write(raw); err != nil {
		return fmt.Errorf("compress user-data: %w", err)
	}
	if err = writer.Close(); err != nil {
		return fmt.Errorf("finish user-data compression: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(buffer.Bytes())
	if len(encoded) > 32768 {
		return fmt.Errorf("compressed OCI user_data exceeds 32 KiB transport budget: %d bytes", len(encoded))
	}
	instanceMetadata["user_data"] = encoded
	return nil
}
