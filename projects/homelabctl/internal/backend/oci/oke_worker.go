package oci

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	ce "github.com/oracle/oci-go-sdk/v65/containerengine"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
)

func (o *OKE) EnsureWorker(ctx context.Context, cluster ce.Cluster, worker config.Node, userData string, log func(string, ...any)) (ce.NodePool, error) {
	name := value(cluster.Name) + "-workers"
	tags := map[string]string{"managed-by": managedBy, "cluster": clusterName, "control-plane": value(cluster.Name)}
	pools, err := o.engine.ListNodePools(ctx, ce.ListNodePoolsRequest{CompartmentId: ptr(o.compartment), ClusterId: cluster.Id, Name: ptr(name)})
	if err != nil {
		return ce.NodePool{}, safeError(err)
	}
	var poolID string
	metadataUpdated := false
	for _, pool := range pools.Items {
		if pool.LifecycleState == ce.NodePoolLifecycleStateDeleted {
			continue
		}
		if poolID != "" || pool.FreeformTags["managed-by"] != managedBy || pool.FreeformTags["control-plane"] != value(cluster.Name) {
			return ce.NodePool{}, fmt.Errorf("OKE worker pool %s is ambiguous or not owned by homelabctl", name)
		}
		poolID = value(pool.Id)
	}
	if poolID == "" {
		options, optionErr := o.engine.GetNodePoolOptions(ctx, ce.GetNodePoolOptionsRequest{NodePoolOptionId: cluster.Id, CompartmentId: ptr(o.compartment), NodePoolOsArch: ce.GetNodePoolOptionsNodePoolOsArchAarch64})
		if optionErr != nil {
			return ce.NodePool{}, safeError(optionErr)
		}
		var imageID, imageName string
		for _, source := range options.Sources {
			image, ok := source.(ce.NodeSourceViaImageOption)
			if !ok || !strings.Contains(value(image.SourceName), "-OKE-"+strings.TrimPrefix(value(cluster.KubernetesVersion), "v")+"-") || !strings.Contains(value(image.SourceName), "aarch64") {
				continue
			}
			if value(image.SourceName) > imageName {
				imageID, imageName = value(image.ImageId), value(image.SourceName)
			}
		}
		if imageID == "" {
			return ce.NodePool{}, fmt.Errorf("no ARM OKE image for %s", value(cluster.KubernetesVersion))
		}
		ad, adErr := o.AvailabilityDomain(ctx, o.compartment, worker.Placement.AvailabilityDomain)
		if adErr != nil {
			return ce.NodePool{}, safeError(adErr)
		}
		var labels []ce.KeyValue
		for key, val := range worker.Labels {
			if strings.HasPrefix(key, "node.kubernetes.io/") || strings.HasPrefix(key, "kubernetes.io/") {
				continue
			}
			labels = append(labels, ce.KeyValue{Key: ptr(key), Value: ptr(val)})
		}
		log("creating OKE worker pool %s using %s", name, imageName)
		_, err = o.engine.CreateNodePool(ctx, ce.CreateNodePoolRequest{CreateNodePoolDetails: ce.CreateNodePoolDetails{
			Name: ptr(name), ClusterId: cluster.Id, CompartmentId: ptr(o.compartment), KubernetesVersion: cluster.KubernetesVersion,
			NodeShape: ptr("VM.Standard.A1.Flex"), NodeShapeConfig: &ce.CreateNodeShapeConfigDetails{Ocpus: ptr(float32(worker.Resources.CPU)), MemoryInGBs: ptr(float32(worker.Resources.MemoryMiB) / 1024)},
			NodeSourceDetails: ce.NodeSourceViaImageDetails{ImageId: ptr(imageID), BootVolumeSizeInGBs: ptr(int64(worker.Storage.DiskGiB))},
			NodeMetadata:      map[string]string{"user_data": base64String(userData)},
			SshPublicKey:      ptr(worker.Auth.SSHPublicKey), InitialNodeLabels: labels, FreeformTags: tags,
			NodeConfigDetails: &ce.CreateNodePoolNodeConfigDetails{Size: ptr(1), PlacementConfigs: []ce.NodePoolPlacementConfigDetails{{AvailabilityDomain: ptr(ad), SubnetId: cluster.EndpointConfig.SubnetId}}},
		}})
		if err != nil {
			return ce.NodePool{}, fmt.Errorf("create OKE worker: %w", safeError(err))
		}
	}
	for {
		if poolID == "" {
			found, listErr := o.engine.ListNodePools(ctx, ce.ListNodePoolsRequest{CompartmentId: ptr(o.compartment), ClusterId: cluster.Id, Name: ptr(name)})
			if listErr != nil {
				return ce.NodePool{}, safeError(listErr)
			}
			for _, item := range found.Items {
				if item.LifecycleState != ce.NodePoolLifecycleStateDeleted {
					poolID = value(item.Id)
				}
			}
		}
		if poolID != "" {
			current, getErr := o.engine.GetNodePool(ctx, ce.GetNodePoolRequest{NodePoolId: ptr(poolID)})
			if getErr != nil {
				return ce.NodePool{}, safeError(getErr)
			}
			log("OKE worker pool %s: %s", name, current.NodePool.LifecycleState)
			switch current.NodePool.LifecycleState {
			case ce.NodePoolLifecycleStateActive:
				if current.NodePool.NodeMetadata["user_data"] != base64String(userData) {
					if metadataUpdated {
						break
					}
					log("updating OKE worker pool %s launch metadata", name)
					_, updateErr := o.engine.UpdateNodePool(ctx, ce.UpdateNodePoolRequest{
						NodePoolId:            ptr(poolID),
						UpdateNodePoolDetails: ce.UpdateNodePoolDetails{NodeMetadata: map[string]string{"user_data": base64String(userData)}},
					})
					if updateErr != nil {
						return ce.NodePool{}, fmt.Errorf("update OKE worker launch metadata: %w", safeError(updateErr))
					}
					metadataUpdated = true
					continue
				}
				for _, node := range current.NodePool.Nodes {
					if node.LifecycleState == ce.NodeLifecycleStateActive {
						return current.NodePool, nil
					}
				}
			case ce.NodePoolLifecycleStateFailed, ce.NodePoolLifecycleStateDeleted, ce.NodePoolLifecycleStateDeleting:
				return ce.NodePool{}, fmt.Errorf("OKE worker pool is %s", current.NodePool.LifecycleState)
			}
		}
		select {
		case <-ctx.Done():
			return ce.NodePool{}, ctx.Err()
		case <-time.After(20 * time.Second):
		}
	}
}

func (o *OKE) Kubeconfig(ctx context.Context, clusterID string) ([]byte, error) {
	response, err := o.engine.CreateKubeconfig(ctx, ce.CreateKubeconfigRequest{ClusterId: ptr(clusterID), CreateClusterKubeconfigContentDetails: ce.CreateClusterKubeconfigContentDetails{TokenVersion: ptr("2.0.0"), Endpoint: ce.CreateClusterKubeconfigContentDetailsEndpointPublicEndpoint}})
	if err != nil {
		return nil, safeError(err)
	}
	defer response.Content.Close()
	return io.ReadAll(response.Content)
}
