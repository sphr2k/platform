FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
ARG TARGETARCH
RUN test "$TARGETARCH" = arm64
COPY unused-dracut.conf /etc/dracut.conf.d/zz-unused.conf
# kairos-init requires some of the packages while it runs, so they go afterwards.
# Its validation insists on mount.nfs. Keep nfs-common, but none of its services.
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    --mount=type=bind,source=unused-packages,target=/unused-packages \
    /kairos-init --model generic --version v0.1.0 && \
    xargs -a /unused-packages apt-get purge -y && apt-get autoremove -y --purge && \
    systemctl disable apt-daily.timer apt-daily-upgrade.timer && \
    systemctl mask rpcbind.service rpcbind.socket nfs-blkmap.service

# Quadlets run as root, so the packages for rootless containers are left out.
RUN apt-get update && \
    apt-get install -y --no-install-recommends podman crun netavark aardvark-dns nftables curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    /kairos-init validate
RUN --mount=type=bind,source=arm64-audit,target=/tmp/arm64-audit \
    sh /tmp/arm64-audit
COPY --from=ghcr.io/sphr2k/platform/platform-agent@sha256:419ed7903c2f2203f5598b1a288b2191b3db8aadd2346ee975fc55a42848492e --chmod=0755 /ko-app/platform-agent /usr/lib/platform-agent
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
