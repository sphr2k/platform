# Kairos k3s image

The shared Docker OCI workflow builds both architectures, runs `k3s --version`
against each built image and publishes from main. The image contains k3s but
starts neither a server nor an agent; consumer host configuration owns the role,
systemd ordering, persistent data and credentials.

An arm64 container smoke test is **not** a Raspberry Pi 4 boot test. Device
media, physical boot, host readiness and verification policy for consuming the
published digest are separate gates in #2. The OCI ingress image is separate.
