package oci

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/core"
)

type testSigner struct{}

func (testSigner) Sign(*http.Request) error { return nil }

func TestAvailableIPv6IsDiscoveredAndReusedWithoutCreation(t *testing.T) {
	creates := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/vnicAttachments"):
			fmt.Fprint(w, `[{"lifecycleState":"ATTACHED","vnicId":"vnic"}]`)
		case strings.HasSuffix(r.URL.Path, "/vnics/vnic"):
			fmt.Fprint(w, `{"subnetId":"subnet","publicIp":"192.0.2.1"}`)
		case strings.HasSuffix(r.URL.Path, "/subnets/subnet"):
			fmt.Fprint(w, `{"vcnId":"vcn"}`)
		case strings.HasSuffix(r.URL.Path, "/ipv6") && r.Method == http.MethodGet:
			fmt.Fprint(w, `[{"lifecycleState":"AVAILABLE","ipAddress":"2001:db8::1"}]`)
		case strings.HasSuffix(r.URL.Path, "/ipv6") && r.Method == http.MethodPost:
			creates++
			fmt.Fprint(w, `{"lifecycleState":"AVAILABLE","ipAddress":"2001:db8::2"}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	defer server.Close()
	client := common.BaseClient{HTTPClient: server.Client(), Signer: testSigner{}, Host: server.URL, BasePath: "/20160918", UserAgent: "homelabctl-test"}
	sdk := &SDK{compute: core.ComputeClient{BaseClient: client}, network: core.VirtualNetworkClient{BaseClient: client}, compartment: "compartment"}
	instance, err := sdk.hydrateInstance(context.Background(), "compartment", Resource{ID: "instance"})
	if err != nil || instance.IPv6 != "2001:db8::1" {
		t.Fatalf("instance=%#v err=%v", instance, err)
	}
	for range 2 {
		address, err := sdk.AssignIPv6(context.Background(), "instance")
		if err != nil || address != "2001:db8::1" {
			t.Fatalf("address=%q err=%v", address, err)
		}
	}
	if creates != 0 {
		t.Fatalf("created %d unnecessary IPv6 addresses", creates)
	}
}
