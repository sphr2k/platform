FROM debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ARG TARGETARCH
RUN test "$TARGETARCH" = arm64
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.7.0@sha256:ddce7e8b176be66d40c21ab58200c62c84d42907cec2f5bbf53a774ddd702421,src=/kairos-init,dst=/kairos-init \
    /kairos-init --model generic --version v0.1.0

# Quadlets run as root, so the packages for rootless containers are left out.
RUN apt-get update && \
    apt-get install -y --no-install-recommends podman crun netavark aardvark-dns nftables curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.7.0@sha256:ddce7e8b176be66d40c21ab58200c62c84d42907cec2f5bbf53a774ddd702421,src=/kairos-init,dst=/kairos-init \
    /kairos-init validate
RUN --mount=type=bind,source=arm64-audit,target=/tmp/arm64-audit \
    sh /tmp/arm64-audit
COPY --from=ghcr.io/sphr2k/platform/platform-agent@sha256:5ad7d0d5f8d49f3ddaf7ddd154214aafc418ab20db08bdaae7460638ec71b013 --chmod=0755 /ko-app/platform-agent /usr/lib/platform-agent
# Oracle's serial console is the PL011 UART.
RUN sed -i 's/set baseExtraConsole="console=ttyS0"$/set baseExtraConsole="console=ttyAMA0,115200"/' /etc/cos/bootargs.cfg && \
    grep -q ttyAMA0,115200 /etc/cos/bootargs.cfg
COPY podman/sshd.conf /etc/ssh/sshd_config.d/00-keys-only.conf
COPY podman/primary.network /usr/lib/systemd/network/10-primary.network
COPY podman/oem.yaml /system/oem/00_podman.yaml
COPY podman/imageguard.json /usr/share/containers/oci/hooks.d/imageguard.json
RUN --mount=type=bind,source=edge,target=/update-src \
    test -x /usr/lib/systemd/system-generators/podman-system-generator && \
    /usr/lib/platform-agent imageguard hook --help >/dev/null && \
    install -m 0644 -t /usr/lib/systemd/system /update-src/*.service /update-src/*.timer && \
    systemctl enable platform-edge-update.timer podman.socket
