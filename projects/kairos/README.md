# Kairos k3s image

The shared Docker OCI workflow builds both architectures, runs `k3s --version`
against each built image and publishes from main. The image contains k3s but
starts neither a server nor an agent; consumer host configuration owns the role,
systemd ordering, persistent data and credentials.

An arm64 container smoke test is **not** a Raspberry Pi 4 boot test. Device
media, physical boot, host readiness and verification policy for consuming the
published digest are separate gates in #2. The OCI ingress image is separate.

The separate `kairos-k3s-rpi4` image targets arm64 and configures Kairos for
the Pi 4, including its kernel and firmware. It is not interchangeable with
the generic arm64 image. The image is the input to a device-media build; neither
the image build nor its container smoke test demonstrates a bootable disk.
