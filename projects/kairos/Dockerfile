FROM debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ARG TARGETARCH
ARG KAIROS_MODEL=generic
ARG K3S_VERSION=v1.34.13+k3s1
RUN set -eu; if [ "$KAIROS_MODEL" = rpi4 ]; then \
      test "$TARGETARCH" = arm64; \
      sed -i 's/^Components: main$/Components: main non-free-firmware/' /etc/apt/sources.list.d/debian.sources; \
    else test "$KAIROS_MODEL" = generic; fi
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.7.0@sha256:ddce7e8b176be66d40c21ab58200c62c84d42907cec2f5bbf53a774ddd702421,src=/kairos-init,dst=/kairos-init \
    /kairos-init --model "$KAIROS_MODEL" --version v0.1.0
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) asset=k3s; hash=b9a7c47aab81db66d0253378ddea0d06f8a6dca4dace7a26db3f00fa2f0e3717 ;; \
      arm64) asset=k3s-arm64; hash=bad32c0c798bce0e883216ed755bbfb3c6a9fbd9b9f1dee32a6be16d256ad033 ;; \
      *) exit 1 ;; \
    esac; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl lvm2 thin-provisioning-tools wireguard-tools; \
    curl --fail --silent --show-error --location --retry 3 "https://github.com/k3s-io/k3s/releases/download/$K3S_VERSION/$asset" -o /tmp/k3s; \
    echo "$hash  /tmp/k3s" | sha256sum --check; \
    install -m 0755 /tmp/k3s /usr/bin/k3s; \
    install -d /usr/lib/platform-update; \
    printf '%s\n' "$K3S_VERSION" > /usr/lib/platform-update/k3s-version; \
    rm -rf /tmp/k3s /var/lib/apt/lists/*
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.7.0@sha256:ddce7e8b176be66d40c21ab58200c62c84d42907cec2f5bbf53a774ddd702421,src=/kairos-init,dst=/kairos-init \
    /kairos-init validate
RUN --mount=type=bind,source=arm64-audit,target=/tmp/arm64-audit \
    if [ "$TARGETARCH" = arm64 ]; then sh /tmp/arm64-audit; fi
RUN set -eu; if [ "$KAIROS_MODEL" = rpi4 ]; then \
      . /etc/kairos-release; \
      test "$KAIROS_MODEL" = rpi4; \
      dpkg-query -W linux-image-arm64 raspi-firmware; \
      test -e /boot/vmlinuz; \
    fi
RUN --mount=type=bind,source=.,target=/update-src \
    bash /update-src/install-verifiers "$TARGETARCH" /usr/lib/platform-update && \
    install -m 0644 /update-src/platform-update-check.service /update-src/platform-update-check.timer /usr/lib/systemd/system/ && \
    systemctl enable platform-update-check.timer
RUN --mount=type=bind,source=.,target=/update-src \
    /usr/lib/platform-update/platformctl host server-update --help | grep -q tick && \
    install -m 0644 /update-src/platform-server-update.service /update-src/platform-server-update.timer /usr/lib/systemd/system/ && \
    systemctl enable platform-server-update.timer

COPY --from=ghcr.io/sphr2k/platform/platform-agent@sha256:acce2274eb276b31fb800dc0f947188ab5f06eb50ce62d6e0cc2b2b332faccbe --chmod=0755 /ko-app/platform-agent /usr/lib/platform-agent
COPY --chmod=0644 platform-agent.service /usr/lib/systemd/system/platform-agent.service
RUN /usr/lib/platform-agent --version && systemctl enable platform-agent.service
