package worker

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sphr2k/platform/projects/homelabctl/internal/config"
	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	authenticationv1 "k8s.io/api/authentication/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/client-go/util/retry"
)

const bootstrapContext = "bootstrap"

func (r *Runner) Connection() (string, []byte, error) {
	api, ca, err := r.Kube.PublicConnection()
	if err != nil {
		return "", nil, err
	}
	if r.ExpectedAPI != "" && api != r.ExpectedAPI {
		return "", nil, fmt.Errorf("selected kubeconfig API differs from platform public API")
	}
	return api, ca, nil
}
func (r *Runner) enroll(ctx context.Context, n config.Node, host string) error {
	api, ca, err := r.Connection()
	if err != nil {
		return err
	}
	client := r.Kube.Typed()
	sa := &corev1.ServiceAccount{Name: "fabrik-bootstrap", Namespace: "homelab-system"}
	if _, err = client.CoreV1().ServiceAccounts(sa.Namespace).Create(ctx, sa, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	binding := &rbacv1.ClusterRoleBinding{Name: "fabrik-bootstrap-serviceaccount", RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "fabrik-bootstrap"}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: sa.Name, Namespace: sa.Namespace}}}
	if _, err = client.RbacV1().ClusterRoleBindings().Create(ctx, binding, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	seconds := int64(600)
	token, err := client.CoreV1().ServiceAccounts(sa.Namespace).CreateToken(ctx, sa.Name, &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &seconds}}, metav1.CreateOptions{})
	if err != nil {
		return err
	}
	limited := clientcmdapi.NewConfig()
	limited.Clusters[bootstrapContext] = &clientcmdapi.Cluster{Server: api, CertificateAuthorityData: ca}
	limited.AuthInfos[bootstrapContext] = &clientcmdapi.AuthInfo{Token: token.Status.Token}
	limited.Contexts[bootstrapContext] = &clientcmdapi.Context{Cluster: bootstrapContext, AuthInfo: bootstrapContext}
	limited.CurrentContext = bootstrapContext
	credential, err := clientcmd.Write(*limited)
	if err != nil {
		return err
	}
	out, err := r.hostPhase(ctx, n, host, hostOptions{Action: hostFabrikBootstrap, Kubeconfig: string(credential), Principal: "system:serviceaccount:homelab-system:fabrik-bootstrap"})
	if err != nil {
		return fmt.Errorf("fabrik bootstrap: %w", err)
	}
	var claim struct {
		Address string `json:"address"`
	}
	if err = json.Unmarshal([]byte(out), &claim); err != nil {
		return err
	}
	address, _, _ := strings.Cut(claim.Address, "/")
	if ip, e := netip.ParseAddr(address); e != nil || !ip.Is4() {
		return fmt.Errorf("invalid Fabrik address")
	}
	csrResult, err := r.hostPhase(ctx, n, host, hostOptions{Action: hostCsr, Node: n})
	if err != nil {
		return err
	}
	var csrData struct {
		CSR string `json:"csr"`
	}
	if err = json.Unmarshal([]byte(csrResult), &csrData); err != nil {
		return err
	}
	csrPEM := csrData.CSR
	if err = validateCSR([]byte(csrPEM), n.Name, "", false); err != nil {
		return err
	}
	csr := &certificatesv1.CertificateSigningRequest{GenerateName: "homelab-join-" + n.Name + "-", Spec: certificatesv1.CertificateSigningRequestSpec{Request: []byte(csrPEM), SignerName: certificatesv1.KubeAPIServerClientKubeletSignerName, Usages: []certificatesv1.KeyUsage{certificatesv1.UsageDigitalSignature, certificatesv1.UsageKeyEncipherment, certificatesv1.UsageClientAuth}}}
	csr, err = client.CertificatesV1().CertificateSigningRequests().Create(ctx, csr, metav1.CreateOptions{})
	if err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = client.CertificatesV1().CertificateSigningRequests().Delete(cleanupCtx, csr.Name, metav1.DeleteOptions{})
	}()
	if err = r.approveCSR(ctx, csr.Name); err != nil {
		return err
	}
	var cert []byte
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); {
		current, e := client.CertificatesV1().CertificateSigningRequests().Get(ctx, csr.Name, metav1.GetOptions{})
		if e != nil {
			return e
		}
		if len(current.Status.Certificate) > 0 {
			cert = current.Status.Certificate
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if len(cert) == 0 {
		return fmt.Errorf("OKE has not signed the verified kubelet CSR")
	}
	services, err := client.CoreV1().Services("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	dns := ""
	for _, s := range services.Items {
		for _, p := range s.Spec.Ports {
			if p.Port == 53 && p.Protocol == corev1.ProtocolUDP {
				if dns != "" && dns != s.Spec.ClusterIP {
					return fmt.Errorf("ambiguous cluster DNS")
				}
				dns = s.Spec.ClusterIP
			}
		}
	}
	if dns == "" {
		return fmt.Errorf("cluster DNS service is missing")
	}
	_, err = r.hostPhase(ctx, n, host, hostOptions{Action: hostEnroll, Node: n, Address: address, API: api, CA: string(ca), Certificate: string(cert), DNS: dns})
	return err
}
func validateCSR(data []byte, node, address string, serving bool) error {
	block, _ := pem.Decode(data)
	if block == nil {
		return fmt.Errorf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return err
	}
	if err = csr.CheckSignature(); err != nil {
		return err
	}
	if csr.Subject.CommonName != "system:node:"+node || len(csr.Subject.Organization) != 1 || csr.Subject.Organization[0] != "system:nodes" {
		return fmt.Errorf("CSR node subject mismatch")
	}
	if len(csr.EmailAddresses) > 0 || len(csr.URIs) > 0 {
		return fmt.Errorf("unexpected CSR SANs")
	}
	if !serving && (len(csr.DNSNames) > 0 || len(csr.IPAddresses) > 0) {
		return fmt.Errorf("unexpected client CSR SANs")
	}
	if serving {
		if len(csr.IPAddresses) == 0 {
			return fmt.Errorf("serving CSR has no node IP")
		}
		for _, ip := range csr.IPAddresses {
			if ip.String() != address {
				return fmt.Errorf("unexpected serving CSR IP %s", ip)
			}
		}
		for _, dns := range csr.DNSNames {
			if dns != node {
				return fmt.Errorf("unexpected serving CSR DNS %s", dns)
			}
		}
	}
	return nil
}
func (r *Runner) verify(ctx context.Context, n config.Node, address string) error {
	if address == "" {
		return fmt.Errorf("worker Fabrik address is missing")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	wanted, err := desiredVersions(r.Files, r.APIVersion)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(3 * time.Minute)
	var last string
	for time.Now().Before(deadline) {
		node, err := r.Kube.GetNode(ctx, n.Name)
		if err == nil {
			info := kube.NodeInfoOf(node)
			provider := "external://" + uuid.NewSHA1(uuid.NameSpaceDNS, []byte(n.Name+".homelab.sphr2k.io")).String()
			if info.InternalIP != address {
				return fmt.Errorf("node InternalIP differs from its Fabrik claim")
			}
			if node.Spec.ProviderID != provider {
				return fmt.Errorf("node provider identity mismatch")
			}
			if e := r.approveServingCSRs(ctx, n.Name, info.InternalIP); e != nil {
				return e
			}
			cilium, e := r.Kube.CiliumReady(ctx, n.Name)
			labels := true
			for k, v := range n.Labels {
				if node.Labels[k] != v {
					labels = false
				}
			}
			if info.Ready && strings.TrimPrefix(node.Status.NodeInfo.KubeletVersion, "v") == wanted[componentKubelet] && labels && e == nil && cilium {
				probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				_, e = r.Kube.Typed().CoreV1().RESTClient().Get().Resource("nodes").Name(n.Name).SubResource("proxy").Suffix("healthz").DoRaw(probeCtx)
				cancel()
				if e == nil {
					return nil
				}
				last = e.Error()
			} else {
				last = "waiting for Ready, target kubelet version, labels and Cilium"
			}
		} else {
			last = err.Error()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return fmt.Errorf("node %s verification timed out: %s", n.Name, last)
}

func containsUsage(usages []certificatesv1.KeyUsage, want certificatesv1.KeyUsage) bool {
	return slices.Contains(usages, want)
}

func (r *Runner) approveServingCSRs(ctx context.Context, nodeName, address string) error {
	csrs, e := r.Kube.Typed().CertificatesV1().CertificateSigningRequests().List(ctx, metav1.ListOptions{})
	if e != nil {
		return e
	}
	for _, csr := range csrs.Items {
		if csr.Spec.SignerName != certificatesv1.KubeletServingSignerName || csr.Spec.Username != "system:node:"+nodeName || len(csr.Status.Certificate) > 0 || len(csr.Status.Conditions) > 0 {
			continue
		}
		if !contains(csr.Spec.Groups, "system:nodes") {
			return fmt.Errorf("serving CSR is not from the node group")
		}
		if e = validateCSR(csr.Spec.Request, nodeName, address, true); e != nil {
			return e
		}
		allowed := map[certificatesv1.KeyUsage]bool{certificatesv1.UsageDigitalSignature: true, certificatesv1.UsageKeyEncipherment: true, certificatesv1.UsageServerAuth: true}
		if len(csr.Spec.Usages) < 2 || len(csr.Spec.Usages) > 3 {
			return fmt.Errorf("unexpected serving CSR usages")
		}
		for _, u := range csr.Spec.Usages {
			if !allowed[u] {
				return fmt.Errorf("unexpected serving CSR usage")
			}
			delete(allowed, u)
		}
		if !containsUsage(csr.Spec.Usages, certificatesv1.UsageServerAuth) || !containsUsage(csr.Spec.Usages, certificatesv1.UsageDigitalSignature) {
			return fmt.Errorf("serving CSR missing required usages")
		}
		if e = r.approveCSR(ctx, csr.Name); e != nil {
			return e
		}

	}

	return nil
}

func (r *Runner) approveCSR(ctx context.Context, name string) error {
	client := r.Kube.Typed().CertificatesV1().CertificateSigningRequests()
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		csr, err := client.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		for _, condition := range csr.Status.Conditions {
			if condition.Type == certificatesv1.CertificateDenied {
				return fmt.Errorf("node CSR was denied")
			}
			if condition.Type == certificatesv1.CertificateApproved {
				return nil
			}
		}
		csr.Status.Conditions = append(csr.Status.Conditions, certificatesv1.CertificateSigningRequestCondition{Type: certificatesv1.CertificateApproved, Status: corev1.ConditionTrue, Reason: "HomelabEnrollment", Message: "Verified node identity, signer and SANs"})
		_, err = client.UpdateApproval(ctx, name, csr, metav1.UpdateOptions{})
		return err
	})
}
