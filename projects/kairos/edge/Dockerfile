FROM debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ARG TARGETARCH
RUN test "$TARGETARCH" = amd64
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.7.0@sha256:ddce7e8b176be66d40c21ab58200c62c84d42907cec2f5bbf53a774ddd702421,src=/kairos-init,dst=/kairos-init \
    /kairos-init --model generic --version v0.1.0

# Bootstrap owns the update journal and private peer settings.
RUN apt-get update && \
    apt-get install -y --no-install-recommends jq nftables wireguard-tools curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN wg --version && \
    test -x /usr/lib/systemd/systemd-networkd && test -x /usr/sbin/nft && \
    test ! -e /usr/bin/k3s && test ! -e /usr/bin/incus && test ! -e /etc/init.d/apparmor
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.7.0@sha256:ddce7e8b176be66d40c21ab58200c62c84d42907cec2f5bbf53a774ddd702421,src=/kairos-init,dst=/kairos-init \
    /kairos-init validate
COPY --from=ghcr.io/sphr2k/platform/platform-agent@sha256:990b124e651c993d636b68e745da3e1deabec1ec73884ed05f1495ce59ffd9a5 --chmod=0755 /ko-app/platform-agent /usr/lib/platform-agent
RUN --mount=type=bind,source=edge,target=/update-src \
    /usr/lib/platform-agent edge-update --help >/dev/null && \
    install -m 0644 -t /usr/lib/systemd/system /update-src/*.service /update-src/*.timer && \
    systemctl enable platform-edge-update.timer
