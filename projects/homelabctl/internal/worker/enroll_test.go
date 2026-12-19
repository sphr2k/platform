package worker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net"
	"testing"

	"github.com/sphr2k/platform/projects/homelabctl/internal/kube"
	certificatesv1 "k8s.io/api/certificates/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

const testAddress = "10.80.1.1"
const testWorker = "worker"

func TestServingCSRRejectsOtherNodeOrAddress(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, subject, dns, ip string
		allowed                bool
	}{
		{"matching", testWorker, testWorker, testAddress, true},
		{"other subject", "other", testWorker, testAddress, false},
		{"other DNS", testWorker, "other", testAddress, false},
		{"other IP", testWorker, testWorker, "10.80.1.2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "system:node:" + tc.subject, Organization: []string{"system:nodes"}}, DNSNames: []string{tc.dns}, IPAddresses: []net.IP{net.ParseIP(tc.ip)}}, key)
			if e != nil {
				t.Fatal(e)
			}
			e = validateCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), testWorker, testAddress, true)
			if (e == nil) != tc.allowed {
				t.Fatalf("allowed=%v error=%v", tc.allowed, e)
			}
		})
	}
}

func TestCSRApprovalRetriesConcurrentStatusUpdate(t *testing.T) {
	client := fake.NewSimpleClientset(&certificatesv1.CertificateSigningRequest{Name: "worker-client"})
	updates := 0
	client.PrependReactor("update", "certificatesigningrequests", func(action ktesting.Action) (bool, runtime.Object, error) {
		updates++
		if updates == 1 {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "certificates.k8s.io", Resource: "certificatesigningrequests"}, "worker-client", errors.New("concurrent signer update"))
		}
		return false, nil, nil
	})
	runner := Runner{Kube: kube.NewWithClients(client, nil)}
	if err := runner.approveCSR(context.Background(), "worker-client"); err != nil {
		t.Fatal(err)
	}
	if updates != 2 {
		t.Fatalf("approval attempts=%d", updates)
	}
}
