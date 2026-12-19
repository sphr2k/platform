package oci

import (
	"github.com/oracle/oci-go-sdk/v65/core"
	"testing"
)

func TestFabrikGatewayRetargetsWorkerWithoutLosingInternetRoute(t *testing.T) {
	existing := []core.RouteRule{
		{Destination: ptr("0.0.0.0/0"), NetworkEntityId: ptr("internet-gateway")},
		{Destination: ptr("10.80.0.0/16"), NetworkEntityId: ptr("retired-worker")},
	}
	routes := fabrikGatewayRoutes(existing, []string{"10.80.0.0/16", "10.246.0.0/16"}, "new-worker")
	if len(routes) != 3 || value(routes[0].NetworkEntityId) != "internet-gateway" {
		t.Fatal("internet route lost or duplicate gateway routes", routes)
	}
	for _, r := range routes[1:] {
		if value(r.NetworkEntityId) != "new-worker" {
			t.Fatal("retired worker still used")
		}
	}
	again := fabrikGatewayRoutes(routes, []string{"10.80.0.0/16", "10.246.0.0/16"}, "new-worker")
	if len(again) != 3 {
		t.Fatal("repeated bootstrap duplicated routes")
	}
}
