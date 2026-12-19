// Package infrastructure runs the externally executed OCI infrastructure stack.
package infrastructure

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"

	"github.com/blang/semver"
	oci "github.com/pulumi/pulumi-oci/sdk/v3/go/oci"
	"github.com/pulumi/pulumi-oci/sdk/v3/go/oci/core"
	"github.com/pulumi/pulumi-oci/sdk/v3/go/oci/identity"
	"github.com/pulumi/pulumi/sdk/v3/go/auto"
	"github.com/pulumi/pulumi/sdk/v3/go/auto/optpreview"
	"github.com/pulumi/pulumi/sdk/v3/go/auto/optup"
	"github.com/pulumi/pulumi/sdk/v3/go/common/apitype"
	"github.com/pulumi/pulumi/sdk/v3/go/common/workspace"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/sphr2k/platform/projects/homelabctl/internal/credentials"
)

const EngineVersion = "3.267.0"
const ProviderVersion = "3.10.0"

type Config struct {
	StateProject         string             `yaml:"stateProject"`
	StateConfig          string             `yaml:"stateConfig"`
	BackendURL           string             `yaml:"backendURL"`
	Stack                string             `yaml:"stack"`
	StateSecret          string             `yaml:"stateSecret"`
	OCICredentialsSecret string             `yaml:"ociCredentialsSecret"`
	ControllerInstanceID string             `yaml:"controllerInstanceId"`
	ClusterID            string             `yaml:"clusterId"`
	VCNID                string             `yaml:"vcnId"`
	RouteTableID         string             `yaml:"routeTableId"`
	SecurityListIDs      []string           `yaml:"securityListIds"`
	DHCPOptionsID        string             `yaml:"dhcpOptionsId"`
	SubnetCIDR           string             `yaml:"subnetCIDR"`
	SubnetDNSLabel       string             `yaml:"subnetDnsLabel"`
	CacheVolume          *CacheVolumeConfig `yaml:"cacheVolume"`
	// Imports explicitly identifies resources adopted by this stack.
	Imports map[string]string `yaml:"imports"`
}

type CacheVolumeConfig struct {
	AvailabilityDomain string `yaml:"availabilityDomain"`
	SizeGiB            int    `yaml:"sizeGiB"`
}

type StateCredentials struct {
	APIToken        string `json:"api_token,omitempty"`
	SessionToken    string `json:"session_token,omitempty"`
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	Passphrase      string `json:"passphrase"`
}

func (c Config) Validate() error {
	u, err := url.Parse(c.BackendURL)
	if err != nil || u.Scheme != "s3" || u.Host == "" || u.Query().Get("endpoint") == "" {
		return fmt.Errorf("infrastructure backendURL requires an R2 S3 backend and endpoint")
	}
	for name, value := range map[string]string{"stateProject": c.StateProject, "stateConfig": c.StateConfig, "stack": c.Stack, "stateSecret": c.StateSecret, "ociCredentialsSecret": c.OCICredentialsSecret, "controllerInstanceId": c.ControllerInstanceID, "clusterId": c.ClusterID, "vcnId": c.VCNID, "routeTableId": c.RouteTableID, "dhcpOptionsId": c.DHCPOptionsID, "subnetCIDR": c.SubnetCIDR, "subnetDnsLabel": c.SubnetDNSLabel} {
		if value == "" {
			return fmt.Errorf("infrastructure %s is required", name)
		}
	}
	if len(c.SecurityListIDs) == 0 {
		return fmt.Errorf("infrastructure securityListIds is required")
	}
	if c.CacheVolume != nil && (c.CacheVolume.AvailabilityDomain == "" || c.CacheVolume.SizeGiB < 50) {
		return fmt.Errorf("infrastructure cacheVolume requires a fixed availabilityDomain and sizeGiB >= 50")
	}
	return nil
}

func Program(c Config, creds credentials.OCICredentials) pulumi.RunFunc {
	return func(ctx *pulumi.Context) error {
		p, err := oci.NewProvider(ctx, "oci", &oci.ProviderArgs{Region: pulumi.String(creds.Region), TenancyOcid: pulumi.String(creds.TenancyOCID), UserOcid: pulumi.String(creds.UserOCID), Fingerprint: pulumi.String(creds.Fingerprint), PrivateKey: pulumi.String(creds.PrivateKey), PrivateKeyPassword: pulumi.String(creds.PrivateKeyPassword)}, pulumi.Version(ProviderVersion))
		if err != nil {
			return err
		}
		opts := func(name string) []pulumi.ResourceOption {
			o := []pulumi.ResourceOption{pulumi.Provider(p), pulumi.Protect(true)}
			if id := c.Imports[name]; id != "" {
				o = append(o, pulumi.Import(pulumi.ID(id)))
			}
			return o
		}
		comp, err := identity.NewCompartment(ctx, "spot-workers", &identity.CompartmentArgs{Name: pulumi.String("homelab-workers-spot"), Description: pulumi.String("Karpenter Spot workers managed by homelabctl"), CompartmentId: pulumi.String(creds.TenancyOCID)}, opts("spot-workers")...)
		if err != nil {
			return err
		}
		if c.CacheVolume != nil {
			cache, err := core.NewVolume(ctx, "spot-buildkite-cache", &core.VolumeArgs{
				AvailabilityDomain: pulumi.String(c.CacheVolume.AvailabilityDomain),
				CompartmentId:      comp.ID(),
				DisplayName:        pulumi.String("homelab-buildkite-spot-cache"),
				SizeInGbs:          pulumi.String(fmt.Sprint(c.CacheVolume.SizeGiB)),
				VpusPerGb:          pulumi.String("10"),
			}, opts("spot-buildkite-cache")...)
			if err != nil {
				return err
			}
			ctx.Export("cacheVolumeId", cache.ID())
		}
		controller, err := identity.NewDynamicGroup(ctx, "spot-controller", &identity.DynamicGroupArgs{Name: pulumi.String("homelab-spot-controller"), Description: pulumi.String("Karpenter controller on the declared native worker"), CompartmentId: pulumi.String(creds.TenancyOCID), MatchingRule: pulumi.String(fmt.Sprintf("ALL {instance.id = '%s'}", c.ControllerInstanceID))}, opts("spot-controller")...)
		if err != nil {
			return err
		}
		workers, err := identity.NewDynamicGroup(ctx, "spot-workers-identity", &identity.DynamicGroupArgs{Name: pulumi.String("homelab-spot-workers"), Description: pulumi.String("Karpenter Spot worker bootstrap identities"), CompartmentId: pulumi.String(creds.TenancyOCID), MatchingRule: comp.ID().ApplyT(func(id pulumi.ID) string { return fmt.Sprintf("ALL {instance.compartment.id = '%s'}", id) }).(pulumi.StringOutput)}, opts("spot-workers-identity")...)
		if err != nil {
			return err
		}
		subnet, err := core.NewSubnet(ctx, "spot-subnet", &core.SubnetArgs{DisplayName: pulumi.String("homelab-workers-spot"), CompartmentId: comp.ID(), VcnId: pulumi.String(c.VCNID), CidrBlock: pulumi.String(c.SubnetCIDR), DnsLabel: pulumi.String(c.SubnetDNSLabel), RouteTableId: pulumi.String(c.RouteTableID), SecurityListIds: pulumi.ToStringArray(c.SecurityListIDs), DhcpOptionsId: pulumi.String(c.DHCPOptionsID)}, opts("spot-subnet")...)
		if err != nil {
			return err
		}
		statements := pulumi.All(comp.ID(), controller.Name, workers.Name).ApplyT(func(v []any) []string {
			compartment := string(v[0].(pulumi.ID))
			cg := v[1].(string)
			wg := v[2].(string)
			prefix := "Allow dynamic-group " + cg + " to "
			out := make([]string, 0, 10)
			for _, r := range []string{"instance-family", "volumes", "volume-attachments"} {
				out = append(out, prefix+"manage "+r+" in compartment id "+compartment)
			}
			for _, resource := range []string{"vnics", "private-ips", "public-ips"} {
				out = append(out, prefix+"manage "+resource+" in compartment id "+compartment)
			}
			out = append(out,
				prefix+"read instance-images in tenancy",
				// The provider discovers shapes in its root cluster compartment.
				prefix+"{INSTANCE_INSPECT} in compartment id "+creds.TenancyOCID+" where request.operation = 'ListShapes'",
				prefix+"read compartments in tenancy where target.compartment.id = '"+compartment+"'",
				prefix+"use subnets in compartment id "+compartment,
				"Allow dynamic-group "+wg+" to {CLUSTER_USE, CLUSTER_JOIN, CLUSTER_READ} in tenancy where target.cluster.id = '"+c.ClusterID+"'",
			)
			if c.CacheVolume != nil {
				workerPrefix := "Allow dynamic-group " + wg + " to "
				out = append(out,
					// Internal attachment authorization omits request.operation; bound by permissions and compartment.
					workerPrefix+"{VOLUME_INSPECT, VOLUME_WRITE} in compartment id "+compartment,
					workerPrefix+"{VOLUME_ATTACHMENT_CREATE} in compartment id "+compartment,
					workerPrefix+"{VOLUME_ATTACHMENT_INSPECT} in compartment id "+compartment,
					workerPrefix+"{INSTANCE_INSPECT, INSTANCE_ATTACH_VOLUME} in compartment id "+compartment,
				)
			}
			return out
		}).(pulumi.StringArrayOutput)
		_, err = identity.NewPolicy(ctx, "spot-policy", &identity.PolicyArgs{Name: pulumi.String("homelab-workers-spot"), Description: pulumi.String("Scoped Karpenter controller and worker permissions"), CompartmentId: pulumi.String(creds.TenancyOCID), Statements: statements}, opts("spot-policy")...)
		if err != nil {
			return err
		}
		ctx.Export("controllerDynamicGroupId", controller.ID())
		ctx.Export("nodeCompartmentId", comp.ID())
		ctx.Export("workerDynamicGroupId", workers.ID())
		ctx.Export("subnetId", subnet.ID())
		ctx.Export("subnetDnsDomain", subnet.SubnetDomainName)
		return nil
	}
}

func Run(ctx context.Context, c Config, creds credentials.OCICredentials, state StateCredentials, apply bool, out io.Writer) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if state.AccessKeyID == "" || state.SecretAccessKey == "" || state.Passphrase == "" || state.SessionToken == "" {
		return fmt.Errorf("infrastructure state credentials are incomplete")
	}
	// Automation API merges with the parent environment; explicitly clear inherited secrets.
	env := map[string]string{}
	for _, entry := range os.Environ() {
		for i := range entry {
			if entry[i] == '=' {
				env[entry[:i]] = ""
				break
			}
		}
	}
	for _, name := range []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "SYSTEMROOT", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if value := os.Getenv(name); value != "" {
			env[name] = value
		}
	}
	maps.Copy(env, map[string]string{"PULUMI_BACKEND_URL": c.BackendURL, "PULUMI_CONFIG_PASSPHRASE": state.Passphrase, "AWS_ACCESS_KEY_ID": state.AccessKeyID, "AWS_SECRET_ACCESS_KEY": state.SecretAccessKey, "AWS_SESSION_TOKEN": state.SessionToken, "AWS_REGION": "auto", "AWS_EC2_METADATA_DISABLED": "true", "AWS_REQUEST_CHECKSUM_CALCULATION": "WHEN_REQUIRED", "AWS_RESPONSE_CHECKSUM_VALIDATION": "WHEN_REQUIRED"})
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	engine, err := auto.InstallPulumiCommand(ctx, &auto.PulumiCommandOptions{Version: semver.MustParse(EngineVersion), Root: filepath.Join(cache, "homelabctl", "pulumi", EngineVersion)})
	if err != nil {
		return fmt.Errorf("install pinned Pulumi engine: %w", err)
	}
	stack, err := auto.UpsertStackInlineSource(ctx, c.Stack, "homelab-oci", Program(c, creds), auto.Pulumi(engine), auto.EnvVars(env), auto.Project(workspace.Project{Name: "homelab-oci", Runtime: workspace.NewProjectRuntimeInfo("go", nil), Backend: &workspace.ProjectBackend{URL: c.BackendURL}}), auto.SecretsProvider("passphrase"))
	if err != nil {
		return fmt.Errorf("open infrastructure stack: %w", err)
	}
	// Provider diagnostics can contain credentials; do not forward raw child output.
	preview, err := stack.Preview(ctx, optpreview.Refresh())
	if err != nil {
		return operationError("preview", err)
	}
	if _, err := fmt.Fprintf(out, "Infrastructure preview: %v\n", preview.ChangeSummary); err != nil {
		return err
	}
	if err := validateChanges(preview.ChangeSummary); err != nil {
		return err
	}
	if !apply {
		return nil
	}
	result, err := stack.Up(ctx, optup.Refresh())
	if err != nil {
		return operationError("update", err)
	}
	if result.Summary.Result != "succeeded" {
		return fmt.Errorf("infrastructure update did not succeed")
	}
	for name, value := range result.Outputs {
		if !value.Secret {
			if _, err := fmt.Fprintf(out, "%s: %v\n", name, value.Value); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateChanges(changes map[apitype.OpType]int) error {
	for _, operation := range []string{"delete", "replace", "create-replacement", "delete-replaced", "import-replacement"} {
		if changes[apitype.OpType(operation)] > 0 {
			return fmt.Errorf("refusing infrastructure %s; explicit migration required", operation)
		}
	}
	return nil
}

// Provider diagnostics can contain secrets. Keep them in a private local file.
func operationError(operation string, cause error) error {
	f, err := os.CreateTemp("", "homelabctl-pulumi-"+operation+"-*.log")
	if err != nil {
		return fmt.Errorf("infrastructure %s failed; could not retain private diagnostics", operation)
	}
	_, writeErr := fmt.Fprintln(f, cause)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		return fmt.Errorf("infrastructure %s failed; diagnostic write failed", operation)
	}
	return fmt.Errorf("infrastructure %s failed; private diagnostics: %s", operation, f.Name())
}
