# platform

Öffentliches Producer-Repository für gemeinsame Plattform-Werkzeuge und Base-Images (gebaut und signiert über `sphr2k/ci`):

- **`homelabctl` / `cloudctl`:** Delivery- und GitOps-CLIs (installierbar über `mise-oci`)
- **`forge`:** OIDC/STS Credential Broker
- **`kairos`:** Immutable OS-Images (`kairos-k3s` für `amd64`/`arm64`, `kairos-ingress` für `amd64`)

- Architekturentscheidungen: [`docs/adr/`](docs/adr/)
- Arbeitsregeln: [`AGENTS.md`](AGENTS.md)
