package oci

import (
	"context"

	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

type Kind string

const (
	KindVCN             Kind = "vcn"
	KindInternetGateway Kind = "internet-gateway"
	KindRouteTable      Kind = "route-table"
	KindSecurityList    Kind = "security-list"
	KindSubnet          Kind = "subnet"
	KindInstance        Kind = "instance"
)

type Route struct {
	Destination, DestinationType, NetworkEntityID string
}

type Rule struct {
	Protocol, Source, Destination, Description string
	MinPort, MaxPort, ICMPType, ICMPCode       int
}

// Resource is the normalized subset of OCI resource fields homelabctl needs
// to discover, validate, plan, and reconcile this fixed worker graph.
type Resource struct {
	Kind                                                   Kind
	ID, Name, CompartmentID, VCNID                         string
	State, CIDR, IPv6CIDR, DNSLabel                        string
	CIDRs                                                  []string
	IPv6CIDRs                                              []string
	IPv6Enabled, Enabled, ProhibitPublicIP                 bool
	RouteTableID                                           string
	SecurityListIDs                                        []string
	Routes                                                 []Route
	Ingress, Egress                                        []Rule
	Tags                                                   map[string]string
	AvailabilityDomain, Shape                              string
	OCPUs, MemoryGiB, BootVolumeGiB                        int
	ImageID, ImageName, SubnetID, VNICID, PublicIPv4, IPv6 string
	UserData, SSHPublicKey                                 string
}

type API interface {
	List(context.Context, Kind, string, string, string) ([]Resource, error)
	Create(context.Context, Resource, string) (Resource, error)
	Update(context.Context, Resource) (Resource, error)
	EnableIPv6(context.Context, string, string) error
	AssignIPv6(context.Context, string) (string, error)
	ResolveImage(context.Context, config.Node) (string, error)
	AvailabilityDomain(context.Context, string, string) (string, error)
	TerminateInstance(context.Context, string, bool) error
}

type Locker interface {
	Lock(context.Context) (context.Context, func(), error)
}

type Credentials struct {
	TenancyOCID, CompartmentOCID, UserOCID, Fingerprint string
	PrivateKey, PrivateKeyPassword, Region              string
}
