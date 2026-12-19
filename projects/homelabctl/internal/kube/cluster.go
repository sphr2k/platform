package kube

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

const (
	applicationRefreshAnnotation    = "argocd.argoproj.io/refresh"
	applicationSetRefreshAnnotation = "argocd.argoproj.io/application-set-refresh"
)

// Exists reports whether the named resource exists.
func (c *Client) Exists(ctx context.Context, resource, name, namespace string) (bool, error) {
	ri, err := c.namedResource(resource, namespace)
	if err != nil {
		return false, err
	}
	_, err = ri.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("get %s/%s: %w", resource, name, err)
	}
	return true, nil
}

// CreateNamespace creates a namespace if absent.
func (c *Client) CreateNamespace(ctx context.Context, name string) error {
	_, err := c.typed.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: name},
	}, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

// WaitCRDEstablished waits for a CRD to become Established.
func (c *Client) WaitCRDEstablished(ctx context.Context, name string, timeout time.Duration) error {
	gvr := schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}
	return c.poll(ctx, timeout, func(ctx context.Context) (bool, error) {
		obj, err := c.dynamic.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return conditionStatus(obj, "Established") == "True", nil
	}, "crd "+name+" Established")
}

// RolloutStatus waits for a Deployment to finish rolling out.
func (c *Client) RolloutStatus(ctx context.Context, namespace, name string, timeout time.Duration) error {
	return c.poll(ctx, timeout, func(ctx context.Context) (bool, error) {
		deploy, err := c.typed.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return deploymentComplete(deploy), nil
	}, "deployment "+namespace+"/"+name+" rollout")
}

func deploymentComplete(d *appsv1.Deployment) bool {
	want := int32(1)
	if d.Spec.Replicas != nil {
		want = *d.Spec.Replicas
	}
	return d.Status.ObservedGeneration >= d.Generation &&
		d.Status.UpdatedReplicas == want &&
		d.Status.ReadyReplicas == want &&
		d.Status.AvailableReplicas == want
}

// ClusterSecretStoreReady reports the Doppler store Ready condition.
func (c *Client) ClusterSecretStoreReady(ctx context.Context, name string) (bool, error) {
	gvr := schema.GroupVersionResource{Group: "external-secrets.io", Version: "v1", Resource: "clustersecretstores"}
	obj, err := c.dynamic.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return false, fmt.Errorf("clustersecretstore %s: %w", name, err)
	}
	return conditionStatus(obj, "Ready") == "True", nil
}

// CertificatesReady reports whether every Certificate is Ready.
func (c *Client) CertificatesReady(ctx context.Context) (bool, error) {
	gvr := schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	list, err := c.dynamic.Resource(gvr).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, fmt.Errorf("certificates: %w", err)
	}
	for i := range list.Items {
		if conditionStatus(&list.Items[i], "Ready") != "True" {
			return false, nil
		}
	}
	return true, nil
}

// ApplicationHealthy reports Synced+Healthy for an Argo Application.
func (c *Client) ApplicationHealthy(ctx context.Context, namespace, name string) (bool, error) {
	gvr := schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}
	obj, err := c.dynamic.Resource(gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return false, fmt.Errorf("application %s/%s: %w", namespace, name, err)
	}
	raw, err := json.Marshal(obj.Object)
	if err != nil {
		return false, err
	}
	status, err := DecodeUnstructuredStatus(raw)
	if err != nil {
		return false, err
	}
	return status.Sync == "Synced" && status.Health == "Healthy", nil
}

// RefreshApplication asks Argo CD to refresh an Application from its source.
func (c *Client) RefreshApplication(ctx context.Context, namespace, name string) error {
	return c.patchAnnotation(ctx, "applications", namespace, name, applicationRefreshAnnotation, "normal")
}

// RefreshApplicationSet asks the ApplicationSet controller to refresh its
// generators after their source descriptors have changed.
func (c *Client) RefreshApplicationSet(ctx context.Context, namespace, name string) error {
	return c.patchAnnotation(ctx, "applicationsets", namespace, name, applicationSetRefreshAnnotation, "true")
}

func (c *Client) patchAnnotation(ctx context.Context, resource, namespace, name, key, value string) error {
	if c.dynamic == nil {
		return fmt.Errorf("dynamic kubernetes client is not configured")
	}
	gvr := schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: resource}
	patch := []byte(fmt.Sprintf(`{"metadata":{"annotations":{%q:%q}}}`, key, value))
	if _, err := c.dynamic.Resource(gvr).Namespace(namespace).Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("refresh %s %s/%s: %w", resource, namespace, name, err)
	}
	return nil
}

// GetSecretField returns one decoded Secret data field.
func (c *Client) GetSecretField(ctx context.Context, namespace, name, key string) ([]byte, error) {
	data, err := c.GetSecretData(ctx, namespace, name)
	if err != nil {
		return nil, err
	}
	value, ok := data[key]
	if !ok || len(value) == 0 {
		return nil, fmt.Errorf("secret %s/%s is missing %s", namespace, name, key)
	}
	return value, nil
}

func (c *Client) namedResource(resource, namespace string) (dynamic.ResourceInterface, error) {
	if c.dynamic == nil {
		return nil, fmt.Errorf("dynamic kubernetes client is not configured")
	}
	gvr, namespaced, ok := wellKnown(resource)
	if !ok {
		return nil, fmt.Errorf("unknown resource %q", resource)
	}
	nri := c.dynamic.Resource(gvr)
	if namespaced {
		return nri.Namespace(namespace), nil
	}
	return nri, nil
}

func (c *Client) poll(ctx context.Context, timeout time.Duration, fn func(context.Context) (bool, error), what string) error {
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	var last error
	for {
		ok, err := fn(ctx)
		if err != nil {
			last = err
		} else if ok {
			return nil
		}
		if time.Now().After(deadline) {
			if last != nil {
				return fmt.Errorf("timeout waiting for %s: %w", what, last)
			}
			return fmt.Errorf("timeout waiting for %s", what)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for %s: %w", what, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}
