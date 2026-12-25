FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
ARG TARGETARCH
RUN test "$TARGETARCH" = arm64
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    /kairos-init --model generic --version v0.1.0

# Quadlets run as root, so the packages for rootless containers are left out.
RUN apt-get update && \
    apt-get install -y --no-install-recommends podman crun netavark aardvark-dns nftables curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    /kairos-init validate
RUN --mount=type=bind,source=arm64-audit,target=/tmp/arm64-audit \
    sh /tmp/arm64-audit
COPY --from=ghcr.io/sphr2k/platform/platform-agent@sha256:cdedaddb800e5d98189dbd9ae9b729a7fecf86388b08b63ebc4de3eb50de84a3 --chmod=0755 /ko-app/platform-agent /usr/lib/platform-agent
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
