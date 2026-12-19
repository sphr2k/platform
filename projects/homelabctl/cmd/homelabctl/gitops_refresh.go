package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/sphr2k/platform/projects/homelabctl/internal/gitops"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
)

type argoRefresh struct {
	client  *kube.Client
	targets gitops.ArgoRefreshTargets
}

func prepareArgoRefresh(kubeconfig string, render gitops.RenderResult, changeSet gitops.ChangeSet) (argoRefresh, error) {
	targets, err := gitops.ResolveArgoRefreshTargets(render, changeSet)
	if err != nil {
		return argoRefresh{}, err
	}
	if len(targets.Applications)+len(targets.ApplicationSets) == 0 {
		return argoRefresh{targets: targets}, nil
	}
	client, err := kube.NewFromKubeconfig(kubeconfig)
	if err != nil {
		return argoRefresh{}, fmt.Errorf("load kubeconfig for Argo refresh: %w", err)
	}
	return argoRefresh{client: client, targets: targets}, nil
}

func (refresh argoRefresh) run(ctx context.Context) error {
	if refresh.client == nil {
		return nil
	}
	for _, name := range refresh.targets.ApplicationSets {
		if err := refresh.client.RefreshApplicationSet(ctx, "argocd", name); err != nil {
			return err
		}
	}
	for _, name := range refresh.targets.Applications {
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
