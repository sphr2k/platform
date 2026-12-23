package homelab

import (
	"context"
	"fmt"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/gitops"
	"github.com/sphr2k/platform/projects/platform/internal/kube"
)

type argoRefresh struct {
	client       *kube.Client
	applications []string
}

func prepareArgoRefresh(kubeconfig string, render gitops.RenderResult, changeSet gitops.ChangeSet) (argoRefresh, error) {
	applications := gitops.RefreshTargets(render, changeSet)
	if len(applications) == 0 {
		return argoRefresh{}, nil
	}
	client, err := kube.NewFromKubeconfig(kubeconfig)
	if err != nil {
		return argoRefresh{}, fmt.Errorf("load kubeconfig for Argo refresh: %w", err)
	}
	return argoRefresh{client: client, applications: applications}, nil
}

func (refresh argoRefresh) run(ctx context.Context) error {
	if refresh.client == nil {
		return nil
	}
	for _, name := range refresh.applications {
		if err := refresh.client.RefreshApplication(ctx, "argocd", name); err != nil {
			return err
		}
	}
	return nil
}

func refreshTargetNames(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}
