package credentials

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	HCloudSecretName = "HETZNER_API_TOKEN"
	ESXiSecretName   = "ESXI_CREDENTIALS"
	SpotSecretName   = "RACKSPACE_SPOT_API_TOKEN"
	OCISecretName    = "OCI_CREDENTIALS"
)

type SecretSource interface {
	Read(context.Context, string) (string, error)
}

type CommandSource struct {
	Project string
	Config  string
}

func (s CommandSource) Read(ctx context.Context, name string) (string, error) {
	value, err := exec.CommandContext(ctx, "doppler", dopplerArgs(s.Project, s.Config, name)...).Output()
	if err != nil {
		return "", fmt.Errorf("read Doppler secret %s", name)
	}
	return strings.TrimSpace(string(value)), nil
}

type Resolver struct {
	LookupEnv func(string) string
	Secrets   SecretSource
}

type ESXiCredentials struct {
	URL      string
	Username string
	Password string
	Insecure bool
}

type OCICredentials struct {
	TenancyOCID        string `json:"tenancy_ocid"`
	CompartmentOCID    string `json:"compartment_ocid"`
	UserOCID           string `json:"user_ocid"`
	Fingerprint        string `json:"fingerprint"`
	PrivateKey         string `json:"private_key"`
	PrivateKeyPassword string `json:"private_key_password"`
	Region             string `json:"region"`
}

type esxiSecret struct {
	Hostname string `json:"hostname"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func DefaultResolver() Resolver {
	project := strings.TrimSpace(os.Getenv("DOPPLER_PROJECT"))
	if project == "" {
		project = "homelab"
	}
	config := strings.TrimSpace(os.Getenv("DOPPLER_CONFIG"))
	if config == "" {
		config = "prd"
	}
	return Resolver{
		LookupEnv: os.Getenv,
		Secrets:   CommandSource{Project: project, Config: config},
	}
}

func (r Resolver) Spot(ctx context.Context, secretName string) (string, error) {
	if token := strings.TrimSpace(r.env("SPOT_REFRESH_TOKEN")); token != "" {
		return token, nil
	}
	if token := strings.TrimSpace(r.env("RACKSPACE_SPOT_API_TOKEN")); token != "" {
		return token, nil
	}
	secretName = defaultSecretName(secretName, SpotSecretName)
	token, err := r.read(ctx, secretName)
	if err != nil {
		return "", err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", fmt.Errorf("Doppler secret %s is empty", secretName)
	}
	return token, nil
}

func (r Resolver) HCloud(ctx context.Context, secretName string) (string, error) {
	if token := strings.TrimSpace(r.env("HCLOUD_TOKEN")); token != "" {
		return token, nil
	}
	secretName = defaultSecretName(secretName, HCloudSecretName)
	token, err := r.read(ctx, secretName)
	if err != nil {
		return "", err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", fmt.Errorf("Doppler secret %s is empty", secretName)
	}
	return token, nil
}

func (r Resolver) ESXi(ctx context.Context, secretName string) (ESXiCredentials, error) {
	credentials := ESXiCredentials{
		URL:      strings.TrimSpace(r.env("GOVC_URL")),
		Username: strings.TrimSpace(r.env("GOVC_USERNAME")),
		Password: r.env("GOVC_PASSWORD"),
	}
	if credentials.URL == "" || credentials.Username == "" || credentials.Password == "" {
		secretName = defaultSecretName(secretName, ESXiSecretName)
		value, err := r.read(ctx, secretName)
		if err != nil {
			return ESXiCredentials{}, err
		}
		var secret esxiSecret
		if err := json.Unmarshal([]byte(value), &secret); err != nil {
			return ESXiCredentials{}, fmt.Errorf("Doppler secret %s is not valid JSON", secretName)
		}
		if credentials.URL == "" {
			credentials.URL = strings.TrimSpace(secret.Hostname)
		}
		if credentials.Username == "" {
			credentials.Username = strings.TrimSpace(secret.Username)
		}
		if credentials.Password == "" {
			credentials.Password = secret.Password
		}
	}

	for _, field := range []struct {
		name  string
		value string
	}{
		{name: "hostname", value: credentials.URL},
		{name: "username", value: credentials.Username},
		{name: "password", value: credentials.Password},
	} {
		if field.value == "" {
			return ESXiCredentials{}, fmt.Errorf("%s is missing from ESXi credentials", field.name)
		}
	}
	credentials.URL = normalizeESXiURL(credentials.URL)

	insecure := r.env("GOVC_INSECURE")
	if insecure == "" {
		credentials.Insecure = true
		return credentials, nil
	}
	parsed, err := strconv.ParseBool(insecure)
	if err != nil {
		return ESXiCredentials{}, fmt.Errorf("GOVC_INSECURE must be a boolean")
	}
	credentials.Insecure = parsed
	return credentials, nil
}

func (r Resolver) OCI(ctx context.Context, secretName string) (OCICredentials, error) {
	secretName = defaultSecretName(secretName, OCISecretName)
	value, err := r.read(ctx, secretName)
	if err != nil {
		return OCICredentials{}, err
	}
	var credentials OCICredentials
	if err := json.Unmarshal([]byte(value), &credentials); err != nil {
		return OCICredentials{}, fmt.Errorf("Doppler secret %s is not valid OCI JSON", secretName)
	}
	for _, field := range []struct{ name, value string }{
		{"tenancy_ocid", credentials.TenancyOCID}, {"user_ocid", credentials.UserOCID},
		{"fingerprint", credentials.Fingerprint}, {"private_key", credentials.PrivateKey}, {"region", credentials.Region},
	} {
		if strings.TrimSpace(field.value) == "" {
			return OCICredentials{}, fmt.Errorf("Doppler secret %s is missing %s", secretName, field.name)
		}
	}
	if credentials.CompartmentOCID == "" {
		credentials.CompartmentOCID = credentials.TenancyOCID
	}
	if credentials.CompartmentOCID != credentials.TenancyOCID {
		return OCICredentials{}, fmt.Errorf("Doppler secret %s compartment_ocid must match the configured tenancy", secretName)
	}
	return credentials, nil
}

func (r Resolver) env(name string) string {
	if r.LookupEnv == nil {
		return ""
	}
	return r.LookupEnv(name)
}

func (r Resolver) read(ctx context.Context, name string) (string, error) {
	if r.Secrets == nil {
		return "", fmt.Errorf("read Doppler secret %s", name)
	}
	value, err := r.Secrets.Read(ctx, name)
	if err != nil {
		return "", fmt.Errorf("read Doppler secret %s", name)
	}
	return value, nil
}

func normalizeESXiURL(value string) string {
	value = strings.TrimRight(value, "/")
	if !strings.HasPrefix(value, "http://") && !strings.HasPrefix(value, "https://") {
		value = "https://" + value
	}
	if !strings.HasSuffix(value, "/sdk") {
		value += "/sdk"
	}
	return value
}

func dopplerArgs(project, config, name string) []string {
	return []string{
		"secrets", "get", name, "--plain",
		"--project", project, "--config", config,
	}
}

func defaultSecretName(configured, fallback string) string {
	if configured != "" {
		return configured
	}
	return fallback
}
