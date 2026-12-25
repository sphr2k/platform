FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
ARG TARGETARCH
RUN test "$TARGETARCH" = amd64
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    /kairos-init --model generic --version v0.1.0

# Bootstrap owns the update journal and private peer settings.
RUN apt-get update && \
    apt-get install -y --no-install-recommends jq nftables wireguard-tools curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN wg --version && \
    test -x /usr/lib/systemd/systemd-networkd && test -x /usr/sbin/nft && \
    test ! -e /usr/bin/k3s && test ! -e /usr/bin/incus && test ! -e /etc/init.d/apparmor
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    /kairos-init validate
COPY --from=ghcr.io/sphr2k/platform/platform-agent@sha256:cdedaddb800e5d98189dbd9ae9b729a7fecf86388b08b63ebc4de3eb50de84a3 --chmod=0755 /ko-app/platform-agent /usr/lib/platform-agent
RUN --mount=type=bind,source=edge,target=/update-src \
    /usr/lib/platform-agent edge-update --help >/dev/null && \
    install -m 0644 -t /usr/lib/systemd/system /update-src/*.service /update-src/*.timer && \
    systemctl enable platform-edge-update.timer
