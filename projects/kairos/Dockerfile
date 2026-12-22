FROM debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ARG TARGETARCH
ARG KAIROS_MODEL=generic
ARG K3S_VERSION=v1.35.12+k3s1
RUN set -eu; if [ "$KAIROS_MODEL" = rpi4 ]; then \
      test "$TARGETARCH" = arm64; \
      sed -i 's/^Components: main$/Components: main non-free-firmware/' /etc/apt/sources.list.d/debian.sources; \
    else test "$KAIROS_MODEL" = generic; fi
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.7.0@sha256:ddce7e8b176be66d40c21ab58200c62c84d42907cec2f5bbf53a774ddd702421,src=/kairos-init,dst=/kairos-init \
    /kairos-init --model "$KAIROS_MODEL" --version v0.1.0
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) asset=k3s; hash=441bc6a6df0a6a6dae20a7519ac574b4c460676c5e910bdfe4e4218c74e33d24 ;; \
      arm64) asset=k3s-arm64; hash=9897d9a2f17870384a4360368b9b73d1ab15b719d870c2c6d750ccba6267e333 ;; \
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

COPY --from=ghcr.io/sphr2k/platform/platform-agent@sha256:7e252472a431b5d1cba0ebfa3464272bb6a11669624e12a83eecef8dd69ceffb --chmod=0755 /ko-app/platform-agent /usr/lib/platform-agent
COPY --chmod=0644 platform-agent.service /usr/lib/systemd/system/platform-agent.service
RUN /usr/lib/platform-agent --version && systemctl enable platform-agent.service
