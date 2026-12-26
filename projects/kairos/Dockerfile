FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
ARG TARGETARCH
ARG KAIROS_MODEL=generic
ARG K3S_VERSION=v1.35.12+k3s1
RUN set -eu; if [ "$KAIROS_MODEL" = rpi4 ]; then \
      test "$TARGETARCH" = arm64; \
      sed -i 's/^Components: main$/Components: main non-free-firmware/' /etc/apt/sources.list.d/debian.sources; \
    else test "$KAIROS_MODEL" = generic; fi
COPY unused-dracut.conf /etc/dracut.conf.d/zz-unused.conf
# kairos-init requires some of the packages while it runs, so they go afterwards.
# Its validation insists on mount.nfs. Keep nfs-common, but none of its services.
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    --mount=type=bind,source=unused-packages,target=/unused-packages \
    /kairos-init --model "$KAIROS_MODEL" --version v0.1.0 && \
    xargs -a /unused-packages apt-get purge -y && apt-get autoremove -y --purge && \
    systemctl disable apt-daily.timer apt-daily-upgrade.timer && \
    systemctl mask rpcbind.service rpcbind.socket nfs-blkmap.service
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) asset=k3s; hash=441bc6a6df0a6a6dae20a7519ac574b4c460676c5e910bdfe4e4218c74e33d24 ;; \
      arm64) asset=k3s-arm64; hash=9897d9a2f17870384a4360368b9b73d1ab15b719d870c2c6d750ccba6267e333 ;; \
      *) exit 1 ;; \
    esac; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl lvm2 thin-provisioning-tools wireguard-tools; \
    if [ "$KAIROS_MODEL" = rpi4 ]; then apt-get install -y --no-install-recommends systemd-zram-generator; fi; \
    curl --fail --silent --show-error --location --retry 3 "https://github.com/k3s-io/k3s/releases/download/$K3S_VERSION/$asset" -o /tmp/k3s; \
    echo "$hash  /tmp/k3s" | sha256sum --check; \
    install -m 0755 /tmp/k3s /usr/bin/k3s; \
    install -d /usr/lib/platform-update; \
    printf '%s\n' "$K3S_VERSION" > /usr/lib/platform-update/k3s-version; \
    rm -rf /tmp/k3s /var/lib/apt/lists/*
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    /kairos-init validate
RUN --mount=type=bind,source=arm64-audit,target=/tmp/arm64-audit \
    if [ "$TARGETARCH" = arm64 ]; then sh /tmp/arm64-audit; fi
RUN set -eu; if [ "$KAIROS_MODEL" = rpi4 ]; then \
      . /etc/kairos-release; \
      test "$KAIROS_MODEL" = rpi4; \
      dpkg-query -W linux-image-arm64 raspi-firmware; \
      test -e /boot/vmlinuz; \
    fi
COPY --from=ghcr.io/sphr2k/platform/platform-agent@sha256:419ed7903c2f2203f5598b1a288b2191b3db8aadd2346ee975fc55a42848492e --chmod=0755 /ko-app/platform-agent /usr/lib/platform-agent
RUN --mount=type=bind,source=.,target=/update-src \
    /usr/lib/platform-agent server-update --help | grep -q tick && \
    install -m 0644 -t /usr/lib/systemd/system /update-src/*.service /update-src/*.timer && \
    install -D -m 0644 /update-src/watchdog.conf /usr/lib/systemd/system.conf.d/50-watchdog.conf && \
    if [ "$KAIROS_MODEL" = rpi4 ]; then \
      install -D -m 0644 /update-src/k3s-memory-rpi4.conf /usr/lib/systemd/system/k3s.service.d/50-memory.conf; \
      install -D -m 0644 /update-src/zram-rpi4.conf /usr/lib/systemd/zram-generator.conf.d/50-size.conf; \
    fi && \
    systemctl enable platform-agent.service platform-update-check.timer platform-server-update.timer
