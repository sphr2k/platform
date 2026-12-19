package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/common"
	ce "github.com/oracle/oci-go-sdk/v65/containerengine"
	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

func TestOKENetworkRefusesToAdoptLegacyWorkerVCN(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Query().Get("displayName") != "homelab-oke" {
			t.Errorf("unexpected mutation or name: %s %s", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `[{"id":"old-vcn","displayName":"homelab-oke","lifecycleState":"AVAILABLE","freeformTags":{"managed-by":"homelabctl","cluster":"homelab","node":"homelab-node-3"}}]`)
	}))
	defer server.Close()
	client := common.BaseClient{HTTPClient: server.Client(), Signer: testSigner{}, Host: server.URL, BasePath: "/20160918", UserAgent: "homelabctl-test"}
	provider := &OKE{SDK: &SDK{network: core.VirtualNetworkClient{BaseClient: client}, compartment: "compartment"}}
	if _, err := provider.ensureNetwork(context.Background(), Resource{Kind: KindVCN, Name: "homelab-oke", CIDRs: []string{"10.78.0.0/16"}}); err == nil {
		t.Fatal("legacy worker network was adopted by OKE")
	}
}

func TestOKEWorkerResumesExistingPoolWithoutCreatingResources(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("resume attempted mutation: %s %s", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/20180222/nodePools":
			_, _ = fmt.Fprint(w, `[{"id":"pool","name":"homelab-oke-workers","lifecycleState":"ACTIVE","freeformTags":{"managed-by":"homelabctl","control-plane":"homelab-oke"}}]`)
		case "/20180222/nodePools/pool":
			_, _ = fmt.Fprintf(w, `{"id":"pool","lifecycleState":"ACTIVE","nodeMetadata":{"user_data":%q},"nodes":[{"id":"worker","lifecycleState":"ACTIVE"}]}`, base64String("cloud-init"))
		default:
			t.Errorf("unexpected request: %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := common.BaseClient{HTTPClient: server.Client(), Signer: testSigner{}, Host: server.URL, BasePath: "/20180222", UserAgent: "homelabctl-test"}
	provider := &OKE{SDK: &SDK{compartment: "compartment"}, engine: ce.ContainerEngineClient{BaseClient: client}}
	pool, err := provider.EnsureWorker(context.Background(), ce.Cluster{Id: new("cluster"), Name: new("homelab-oke")}, config.Node{}, "cloud-init", func(string, ...any) {})
	if err != nil || value(pool.Id) != "pool" {
		t.Fatalf("resume failed: pool=%s error=%v", value(pool.Id), err)
	}
}

func TestOCIAllICMPv6RoundTripPreservesPacketTooBigAndEcho(t *testing.T) {
	rules := []Rule{{Protocol: "58", Source: "::/0", ICMPType: -1, ICMPCode: -1}}
	for range 2 {
		converted := toIngress(rules)
		if converted[0].IcmpOptions != nil {
			t.Fatal("all ICMPv6 became a single type/code, breaking PMTU or health probes")
		}
		rules = fromIngress(converted)
	}
}

func TestSecurityRulesOmitEmptyDescriptions(t *testing.T) {
	for _, description := range []string{"", "API access"} {
		rule := Rule{Protocol: "6", Source: "0.0.0.0/0", Destination: "0.0.0.0/0", MinPort: 6443, MaxPort: 6443, Description: description}
		for _, got := range []*string{toIngress([]Rule{rule})[0].Description, toEgress([]Rule{rule})[0].Description} {
			if description == "" && got != nil {
				t.Fatal("OCI rejects empty descriptions; omit the field")
			}
			if description != "" && (got == nil || *got != description) {
				t.Fatal("explicit description was lost")
			}
		}
	}
}

func TestOKEWorkerUpdatesChangedLaunchMetadataWithoutCreatingResources(t *testing.T) {
	metadata := base64String("old-cloud-init")
	updates := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/20180222/nodePools":
			_, _ = fmt.Fprint(w, `[{"id":"pool","name":"homelab-oke-workers","lifecycleState":"ACTIVE","freeformTags":{"managed-by":"homelabctl","control-plane":"homelab-oke"}}]`)
		case r.Method == http.MethodGet && r.URL.Path == "/20180222/nodePools/pool":
			_, _ = fmt.Fprintf(w, `{"id":"pool","lifecycleState":"ACTIVE","nodeMetadata":{"user_data":%q},"nodes":[{"id":"worker","lifecycleState":"ACTIVE"}]}`, metadata)
		case r.Method == http.MethodPut && r.URL.Path == "/20180222/nodePools/pool":
			var details ce.UpdateNodePoolDetails
			if err := json.NewDecoder(r.Body).Decode(&details); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if details.NodeMetadata["user_data"] != base64String("cloud-init") {
				t.Errorf("incorrect launch metadata: %v", details.NodeMetadata)
			}
			metadata = details.NodeMetadata["user_data"]
			updates++
			_, _ = fmt.Fprint(w, `{}`)
		default:
			t.Errorf("unexpected resource operation: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	client := common.BaseClient{HTTPClient: server.Client(), Signer: testSigner{}, Host: server.URL, BasePath: "/20180222", UserAgent: "homelabctl-test"}
	provider := &OKE{SDK: &SDK{compartment: "compartment"}, engine: ce.ContainerEngineClient{BaseClient: client}}
	for range 2 {
		pool, err := provider.EnsureWorker(context.Background(), ce.Cluster{Id: new("cluster"), Name: new("homelab-oke")}, config.Node{}, "cloud-init", func(string, ...any) {})
		if err != nil || value(pool.Id) != "pool" {
			t.Fatalf("resume failed: pool=%s error=%v", value(pool.Id), err)
		}
	}
	if updates != 1 {
		t.Fatalf("metadata updates=%d, want one across repeated resumes", updates)
	}
}
