FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
ARG TARGETARCH
RUN test "$TARGETARCH" = amd64
COPY unused-dracut.conf /etc/dracut.conf.d/zz-unused.conf
# kairos-init requires some of the packages while it runs, so they go afterwards.
# Its validation insists on mount.nfs. Keep nfs-common, but none of its services.
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    --mount=type=bind,source=unused-packages,target=/unused-packages \
    /kairos-init --model generic --version v0.1.0 && \
    xargs -a /unused-packages apt-get purge -y && apt-get autoremove -y --purge && \
    systemctl disable apt-daily.timer apt-daily-upgrade.timer && \
    systemctl mask rpcbind.service rpcbind.socket nfs-blkmap.service

# Bootstrap owns the update journal and private peer settings.
RUN apt-get update && \
    apt-get install -y --no-install-recommends jq nftables wireguard-tools curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN wg --version && \
    test -x /usr/lib/systemd/systemd-networkd && test -x /usr/sbin/nft && \
    test ! -e /usr/bin/k3s && test ! -e /usr/bin/incus && test ! -e /etc/init.d/apparmor
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.9.3@sha256:0fee48fe520f6ed5db04717765f72410830e331a3c0d83f79db8240dd75e0e21,src=/kairos-init,dst=/kairos-init \
    /kairos-init validate
COPY --from=ghcr.io/sphr2k/platform/platform-agent@sha256:419ed7903c2f2203f5598b1a288b2191b3db8aadd2346ee975fc55a42848492e --chmod=0755 /ko-app/platform-agent /usr/lib/platform-agent
RUN --mount=type=bind,source=edge,target=/update-src \
    /usr/lib/platform-agent edge-update --help >/dev/null && \
    install -m 0644 -t /usr/lib/systemd/system /update-src/*.service /update-src/*.timer && \
    systemctl enable platform-edge-update.timer
