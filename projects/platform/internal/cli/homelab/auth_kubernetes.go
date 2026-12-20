package homelab

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/spf13/cobra"
	"github.com/sphr2k/platform/projects/platform/internal/kubernetesauth"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientauthv1 "k8s.io/client-go/pkg/apis/clientauthentication/v1"
)

func newAuthCommand(state *commandState) *cobra.Command {
	auth := &cobra.Command{
		Use:   "auth",
		Short: "Issue short-lived operator credentials",
		Args:  cobra.NoArgs,
	}
	var resourceOverride string
	kubernetes := &cobra.Command{
		Use:   "kubernetes",
		Short: "Authenticate kubectl through Cloudflare Access Managed OAuth",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			infoRaw := os.Getenv("KUBERNETES_EXEC_INFO")
			if infoRaw == "" {
				return errors.New("KUBERNETES_EXEC_INFO is required; configure this command as a kubectl ExecCredential plugin")
			}
			var info clientauthv1.ExecCredential
			if err := json.Unmarshal([]byte(infoRaw), &info); err != nil {
				return errors.New("KUBERNETES_EXEC_INFO is not a valid v1 ExecCredential request")
			}
			resource := resourceOverride
			if resource == "" {
				if info.Spec.Cluster == nil || info.Spec.Cluster.Server == "" {
					return errors.New("ExecCredential cluster information is missing; set provideClusterInfo: true in kubeconfig")
				}
				resource = info.Spec.Cluster.Server
			}

			token, err := (kubernetesauth.Client{
				Resource:    resource,
				Interactive: info.Spec.Interactive && !state.nonInteractive,
				Stderr:      state.runtime.Streams.Err,
			}).GetToken(cmd.Context())
			if err != nil {
				return err
			}

			expiry := metav1.NewTime(token.Expiry)
			response := clientauthv1.ExecCredential{
				TypeMeta: metav1.TypeMeta{
					APIVersion: "client.authentication.k8s.io/v1",
					Kind:       "ExecCredential",
				},
				Status: &clientauthv1.ExecCredentialStatus{
					Token:               token.AccessToken,
					ExpirationTimestamp: &expiry,
				},
			}
			encoder := json.NewEncoder(state.runtime.Streams.Out)
			encoder.SetEscapeHTML(false)
			return encoder.Encode(response)
		},
	}
	kubernetes.Flags().StringVar(&resourceOverride, "resource", "", "Override protected resource URL (normally read from KUBERNETES_EXEC_INFO)")
	auth.AddCommand(kubernetes)
	return auth
}
