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

## Installation media

Dispatch Kairos installation media on protected main with the original build
commit, run ID, attempt and signed OCI digest. Select generic for the amd64
ISO or rpi4 for the arm64 RAW disk. The reusable workflow pins the trusted
producer revision. Review that trust pin when upgrading the producer.
Download the matching artifact within seven days, verify SHA256SUMS and
compare OCI_IMAGE to the inventory before writing any device. Keep private
configuration separate. Boot and restore require independent acceptance.

## Update evidence check

The timer invokes a read-only verifier as a dynamic user. Without
`/etc/platform-update.env` the service is skipped. A trusted OEM stage may
set `KAIROS_IMAGE` to a full candidate reference with its sha256 digest.
Check the service journal for the verified sequence or a failed check.
The timer cannot install an image or reboot the host.

To refresh platformctl, verify the platform-cli index provenance against
the pinned go-cli workflow, main commit and run. Check each Linux child
manifest against the index digest descriptors before updating the archive
hashes and index reference in install-verifiers.
