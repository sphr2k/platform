FROM debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ARG TARGETARCH
ARG K3S_VERSION=v1.34.3+k3s1
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.7.0@sha256:ddce7e8b176be66d40c21ab58200c62c84d42907cec2f5bbf53a774ddd702421,src=/kairos-init,dst=/kairos-init \
    /kairos-init --version v0.1.0
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) asset=k3s; hash=f95350e3997165974d1d1406f01aabaf869aed7ca790cc2d83a92a82f26a06c5 ;; \
      arm64) asset=k3s-arm64; hash=fa37b06df7ae82b46de6679a8682b6ece2adf531709bed6299086716c1038147 ;; \
      *) exit 1 ;; \
    esac; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl lvm2 wireguard-tools; \
    curl --fail --silent --show-error --location --retry 3 "https://github.com/k3s-io/k3s/releases/download/$K3S_VERSION/$asset" -o /tmp/k3s; \
    echo "$hash  /tmp/k3s" | sha256sum --check; \
    install -m 0755 /tmp/k3s /usr/local/bin/k3s; \
    rm -rf /tmp/k3s /var/lib/apt/lists/*
RUN --mount=type=bind,from=quay.io/kairos/kairos-init:v4.7.0@sha256:ddce7e8b176be66d40c21ab58200c62c84d42907cec2f5bbf53a774ddd702421,src=/kairos-init,dst=/kairos-init \
    /kairos-init validate
