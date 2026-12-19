// Package visibility contains safe transformations for bounded L7 diagnostic sessions.
package visibility

import (
	"fmt"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	argoTrackingAnnotation = "argocd.argoproj.io/tracking-id"
	argoInstanceLabel      = "argocd.argoproj.io/instance"
)

// Target identifies one namespaced workload used by an ad-hoc visibility session.
type Target struct {
	Namespace string
	Workload  string
}

// ParseTarget accepts the canonical namespace/workload spelling.
func ParseTarget(value string) (Target, error) {
	parts := strings.Split(strings.TrimSpace(value), "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return Target{}, fmt.Errorf("target must be NAMESPACE/WORKLOAD")
	}
	return Target{Namespace: strings.TrimSpace(parts[0]), Workload: strings.TrimSpace(parts[1])}, nil
}

// PolicyName returns the deterministic CNP name rendered by homelab-app-template.
func (t Target) PolicyName() string {
	return t.Workload + "-ingress"
}

// OwningApplication derives the Argo Application from live resource tracking
// metadata. It deliberately refuses to guess from the workload name.
func OwningApplication(obj *unstructured.Unstructured) (string, error) {
	if obj == nil {
		return "", fmt.Errorf("policy is nil")
	}
	if tracking := strings.TrimSpace(obj.GetAnnotations()[argoTrackingAnnotation]); tracking != "" {
		app, _, ok := strings.Cut(tracking, ":")
		app = strings.TrimSpace(app)
		if !ok || app == "" {
			return "", fmt.Errorf("invalid %s value %q", argoTrackingAnnotation, tracking)
		}
		return app, nil
	}
	if app := strings.TrimSpace(obj.GetLabels()[argoInstanceLabel]); app != "" {
		return app, nil
	}
	return "", fmt.Errorf("policy %s/%s has no Argo tracking metadata", obj.GetNamespace(), obj.GetName())
}

// HTTPUpgrade is the result of adding L7 visibility to an existing L4 rule.
type HTTPUpgrade struct {
	Policy            *unstructured.Unstructured
	AlreadyObservable bool
}

// AddHTTPVisibility returns a deep-copied CNP with exactly one existing TCP
// destination-port rule upgraded to an allow-all HTTP parser rule.
//
// It never adds a caller, ingress rule, destination port, or endpoint selector.
// Ambiguous/missing ports and pre-existing non-HTTP L7 rules are refused.
func AddHTTPVisibility(policy *unstructured.Unstructured, port int) (HTTPUpgrade, error) {
	if policy == nil {
		return HTTPUpgrade{}, fmt.Errorf("policy is nil")
	}
	if port < 1 || port > 65535 {
		return HTTPUpgrade{}, fmt.Errorf("port must be between 1 and 65535")
	}

	out := policy.DeepCopy()
	ingress, found, err := unstructured.NestedSlice(out.Object, "spec", "ingress")
	if err != nil {
		return HTTPUpgrade{}, fmt.Errorf("read spec.ingress: %w", err)
	}
	if !found || len(ingress) == 0 {
		return HTTPUpgrade{}, fmt.Errorf("policy %s/%s has no ingress rules", out.GetNamespace(), out.GetName())
	}

	type match struct {
		ingressIndex int
		toPortIndex  int
	}
	var matches []match
	already := false
	portText := strconv.Itoa(port)

	for i, rawIngress := range ingress {
		rule, ok := rawIngress.(map[string]any)
		if !ok {
			return HTTPUpgrade{}, fmt.Errorf("spec.ingress[%d] is not an object", i)
		}
		toPortsRaw, ok := rule["toPorts"]
		if !ok {
			continue
		}
		toPorts, ok := toPortsRaw.([]any)
		if !ok {
			return HTTPUpgrade{}, fmt.Errorf("spec.ingress[%d].toPorts is not a list", i)
		}
		for j, rawToPort := range toPorts {
			toPort, ok := rawToPort.(map[string]any)
			if !ok {
				return HTTPUpgrade{}, fmt.Errorf("spec.ingress[%d].toPorts[%d] is not an object", i, j)
			}
			portsRaw, ok := toPort["ports"]
			if !ok {
				continue
			}
			ports, ok := portsRaw.([]any)
			if !ok {
				return HTTPUpgrade{}, fmt.Errorf("spec.ingress[%d].toPorts[%d].ports is not a list", i, j)
			}
			matched := false
			for k, rawPort := range ports {
				portSpec, ok := rawPort.(map[string]any)
				if !ok {
					return HTTPUpgrade{}, fmt.Errorf("spec.ingress[%d].toPorts[%d].ports[%d] is not an object", i, j, k)
				}
				if fmt.Sprint(portSpec["port"]) != portText {
					continue
				}
				protocol := strings.ToUpper(strings.TrimSpace(fmt.Sprint(portSpec["protocol"])))
				if protocol != "" && protocol != "TCP" {
					return HTTPUpgrade{}, fmt.Errorf("port %d uses protocol %s, not TCP", port, protocol)
				}
				matched = true
			}
			if !matched {
				continue
			}
			if len(ports) != 1 {
				return HTTPUpgrade{}, fmt.Errorf("port %d shares a toPorts rule with other ports; refusing to change their L7 handling", port)
			}

			matches = append(matches, match{ingressIndex: i, toPortIndex: j})
			if rulesRaw, ok := toPort["rules"]; ok {
				rules, ok := rulesRaw.(map[string]any)
				if !ok {
					return HTTPUpgrade{}, fmt.Errorf("existing L7 rules for port %d are malformed", port)
				}
				if httpRules, ok := rules["http"]; ok {
					list, valid := httpRules.([]any)
					if !valid || len(list) == 0 {
						return HTTPUpgrade{}, fmt.Errorf("port %d has malformed or empty HTTP rules", port)
					}
					already = true
					continue
				}
				if len(rules) != 0 {
					return HTTPUpgrade{}, fmt.Errorf("port %d already has non-HTTP L7 rules", port)
				}
			}
		}
	}

	if len(matches) == 0 {
		return HTTPUpgrade{}, fmt.Errorf("policy %s/%s does not contain TCP port %d", out.GetNamespace(), out.GetName(), port)
	}
	if len(matches) != 1 {
		return HTTPUpgrade{}, fmt.Errorf("policy %s/%s contains %d matching rules for port %d; refusing ambiguous mutation", out.GetNamespace(), out.GetName(), len(matches), port)
	}
	if already {
		return HTTPUpgrade{Policy: out, AlreadyObservable: true}, nil
	}

	m := matches[0]
	rule := ingress[m.ingressIndex].(map[string]any)
	toPorts := rule["toPorts"].([]any)
	toPort := toPorts[m.toPortIndex].(map[string]any)
	toPort["rules"] = map[string]any{"http": []any{map[string]any{}}}
	toPorts[m.toPortIndex] = toPort
	rule["toPorts"] = toPorts
	ingress[m.ingressIndex] = rule
	if err := unstructured.SetNestedSlice(out.Object, ingress, "spec", "ingress"); err != nil {
		return HTTPUpgrade{}, fmt.Errorf("write spec.ingress: %w", err)
	}

	return HTTPUpgrade{Policy: out}, nil
}
