# Forge

Forge authorizes OCI proxy operations and exchanges verified OIDC workload
identities for scoped GitHub installation tokens, Cloudflare account tokens,
temporary R2 credentials and read-only Doppler service tokens.

See the [configuration contract](config/forge/README.md) for policy validation
and example requests. Keep deployment policies and credentials private.

Run `mise run check` to test and lint. The pinned sphr2k/ci workflow uses ko
to publish signed candidate images for Linux amd64 and arm64. Deployment
approval remains independent of image publication.

After building `bin/forge`, run `uv run --with cryptography python test/forge/smoke.py`
for isolated HTTP tests against a local registry fixture.
