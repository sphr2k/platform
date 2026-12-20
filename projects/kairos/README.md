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

`platform-update-check.timer` invokes a read-only verifier as a dynamic user. Without
`/etc/platform-update.env` the service is skipped. A trusted OEM stage may
set `KAIROS_IMAGE` to a full candidate reference with its sha256 digest.
Check the service journal for the verified sequence or a failed check.
This check cannot install an image or reboot the host.

To refresh platformctl, verify the platform-cli index provenance against
the pinned go-cli workflow, main commit and run. Check each Linux child
manifest against the index digest descriptors before updating the archive
hashes and index reference in install-verifiers.

## Raspberry Pi server updates

Only the rpi4 image enables the two server timers. On an existing server,
verify the running image against its deployment records before initializing
the journal once with the approved, digest-qualified reference. Run as root
with /usr/lib/platform-update on PATH.

```sh
platformctl host server-update initialize "$INSTALLED_IMAGE"
platformctl host discover-update rpi4
```

At 03:00 Europe/Berlin, platform-server-update.timer checks for a newer
signed deployment approval. Missed windows are skipped. The service requires
state.json and restore.json in /usr/local/var/lib/platform-update (root,
0700). After a successful isolated restore, atomically install restore.json
as root with mode 0600. Record Installed and Target as full image references,
ArchiveSHA256 as the archive's lowercase hex checksum, and Snapshot and
Verified as RFC 3339 timestamps. The snapshot must be at most 24 hours old.
A release approval alone cannot trigger a reboot without this evidence.

Three minutes after boot, platform-server-confirm.timer checks any pending
transition against the active slot, boot ID, k3s service, API and node
readiness. If confirmation fails, inspect the journal and both service logs
before recovery. A pending transition blocks further staging. Keep the
journal intact.

## ARM64 boot acceptance

The image build checks native and compat syscall names. On the first real
boot, check both units and the kernel state as root.

```sh
systemctl show audit-rules.service -p Result -p ExecMainStatus -p ExecMainStartTimestamp
systemctl is-active auditd.service
auditctl -s
auditctl -l
```

Require a successful rules load this boot, active auditd, enabled 2,
a nonzero daemon PID and rules from
both ABIs. Inspect the boot journal for rejected rules. A partial rule list
can survive a failed load while auditd is stopped. Correct failures in the
image and verify on the next boot. The final rule locks changes until reboot.
